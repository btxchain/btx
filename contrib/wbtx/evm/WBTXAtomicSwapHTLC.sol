// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title WBTXAtomicSwapHTLC — trustless BTX <-> EVM atomic swaps (bridge Model B), hardened.
/// @notice EVM leg of a hash-timelock atomic swap whose hashlock is byte-compatible with BTX's P2MR
///         HTLC leaf: `OP_SHA256` of a 32-byte preimage. The EVM `sha256` precompile is the same
///         digest, so a single 32-byte hashlock secures both chains. Revealing the preimage to claim
///         one leg exposes it on-chain for the counterparty to claim the other.
///
/// Trust model: NONE beyond the two chains' consensus. Hardened per contrib/wbtx/SECURITY.md:
///   - SafeERC20 (tolerates tokens that return no bool) + balance-delta accounting: `open` custodies
///     only the exact amount and reverts on fee-on-transfer tokens. Rebasing tokens are NOT supported:
///     all swaps in a token share one balance, so a negative rebase leaves the contract short and the
///     last swaps to settle in that token revert.
///   - Swap id derived IN-CONTRACT from (sender, recipient, token, amount, hashlock, timeout, salt) so
///     it cannot be front-run / squatted by a third party (an attacker's different msg.sender yields a
///     different id).
///   - ReentrancyGuard on claim/refund; checks-effects-interactions throughout.
///   - Enforced min/max timeout bounds (sanity). NOTE: cross-chain timeout *asymmetry* (the slow/first
///     leg must have the strictly longer timeout) cannot be enforced on-chain — the SDK/integrator MUST
///     enforce it; see SECURITY.md §HTLC and contrib/wbtx/README.md.
///   UNAUDITED reference.
contract WBTXAtomicSwapHTLC is ReentrancyGuard {
    using SafeERC20 for IERC20;

    enum State { INVALID, OPEN, CLAIMED, REFUNDED }

    struct Swap {
        address token;
        address sender;
        address recipient;
        uint256 amount;     // actual amount custodied (post-transfer balance delta)
        bytes32 hashlock;  // SHA-256(preimage)
        uint64  timeout;    // unix seconds; refund allowed at/after this
        State   state;
    }

    /// @dev Sanity bounds (NOT the cross-chain asymmetry rule). Tune per deployment.
    uint64 public constant MIN_TIMEOUT = 6 hours;
    uint64 public constant MAX_TIMEOUT = 30 days;

    mapping(bytes32 => Swap) public swaps;

    event Opened(bytes32 indexed id, address indexed token, address indexed recipient,
                 address sender, uint256 amount, bytes32 hashlock, uint64 timeout);
    event Claimed(bytes32 indexed id, bytes preimage);
    event Refunded(bytes32 indexed id);

    error IdExists();
    error ZeroAddress();
    error ZeroAmount();
    error BadTimeout();
    error NotOpen();
    error BadPreimage();
    error Expired();
    error TooEarly();
    error NoValueReceived();
    error AmountMismatch(uint256 requested, uint256 received);

    /// @dev BTX-compatible hashlock: SHA-256(preimage) (precompile 0x02).
    function btxSha256(bytes calldata preimage) public pure returns (bytes32) {
        return sha256(preimage);
    }

    /// @notice Deterministic, squat-proof swap id. Bound to msg.sender so a third party cannot
    ///         pre-register the same logical swap. `salt` disambiguates a sender's identical swaps.
    function computeId(
        address recipient, address token, uint256 amount, bytes32 hashlock, uint64 timeout, bytes32 salt
    ) public view returns (bytes32) {
        return keccak256(abi.encode(
            block.chainid, address(this), msg.sender, recipient, token, amount, hashlock, timeout, salt
        ));
    }

    /// @notice Lock `amount` of `token` to `recipient`, claimable with the preimage of `hashlock`
    ///         until `timeout`. Caller must `approve` first. Returns the derived swap id.
    function open(
        address recipient, address token, uint256 amount, bytes32 hashlock, uint64 timeout, bytes32 salt
    ) external nonReentrant returns (bytes32 id) {
        if (recipient == address(0) || token == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        if (timeout < block.timestamp + MIN_TIMEOUT || timeout > block.timestamp + MAX_TIMEOUT) revert BadTimeout();

        id = computeId(recipient, token, amount, hashlock, timeout, salt);
        if (swaps[id].state != State.INVALID) revert IdExists();

        // Balance-delta accounting: reject fee-on-transfer underfunding and custody only exact swaps.
        IERC20 t = IERC20(token);
        uint256 before = t.balanceOf(address(this));
        t.safeTransferFrom(msg.sender, address(this), amount);
        uint256 received = t.balanceOf(address(this)) - before;
        if (received == 0) revert NoValueReceived();
        if (received != amount) revert AmountMismatch(amount, received);

        swaps[id] = Swap({
            token: token, sender: msg.sender, recipient: recipient, amount: received,
            hashlock: hashlock, timeout: timeout, state: State.OPEN
        });
        emit Opened(id, token, recipient, msg.sender, received, hashlock, timeout);
    }

    /// @notice Claim with the preimage; reveals it on-chain for the BTX leg.
    ///         The preimage must be 32 bytes, the same length the BTX SHA-256 claim leaf accepts.
    function claim(bytes32 id, bytes calldata preimage) external nonReentrant {
        Swap storage s = swaps[id];
        if (s.state != State.OPEN) revert NotOpen();
        if (block.timestamp >= s.timeout) revert Expired();
        if (preimage.length != 32) revert BadPreimage();
        if (btxSha256(preimage) != s.hashlock) revert BadPreimage();
        s.state = State.CLAIMED;                              // effects before interaction
        IERC20(s.token).safeTransfer(s.recipient, s.amount);
        emit Claimed(id, preimage);
    }

    /// @notice Refund to the sender at/after timeout if unclaimed (callable by anyone).
    function refund(bytes32 id) external nonReentrant {
        Swap storage s = swaps[id];
        if (s.state != State.OPEN) revert NotOpen();
        if (block.timestamp < s.timeout) revert TooEarly();
        s.state = State.REFUNDED;
        IERC20(s.token).safeTransfer(s.sender, s.amount);
        emit Refunded(id);
    }
}
