"""Conservative timing and budget policy; estimated block time is not a guarantee."""
from dataclasses import dataclass, asdict
from .canonical import integer, atoms, digest, hex32
from .assets import Asset
from .errors import require

@dataclass(frozen=True)
class ChainClock:
    family: str
    height: int
    timestamp: int
    observed_at: int
    fastest_block_seconds: int
    slowest_block_seconds: int
    stalled: bool = False
    # Blocks this node already has headers for and has not connected yet.
    # A reveal waits while that gap is more than a couple of blocks.
    headers_behind: int = 0
    # Header time of the tip when timestamp is not it (UTXO planning uses median time past); 0 if it is.
    tip_time: int = 0

    def __post_init__(self):
        require(self.family in {"btx", "btc", "ltc", "evm"}, "CHAIN_CLOCK", "Unknown chain")
        for v in (self.height, self.timestamp, self.observed_at): integer(v)
        integer(self.fastest_block_seconds, lo=1)
        integer(self.slowest_block_seconds, lo=self.fastest_block_seconds)
        require(type(self.stalled) is bool, "CHAIN_CLOCK", "stalled must be boolean")
        integer(self.headers_behind)
        integer(self.tip_time)

    def tip_age(self, now):
        return max(0, now - (self.tip_time or self.timestamp))

@dataclass(frozen=True)
class Deadline:
    domain: str
    value: int

    def __post_init__(self):
        require(self.domain in {"height", "timestamp"}, "LOCK_DOMAIN", "Unknown deadline domain")
        integer(self.value, lo=1)
        if self.domain == "height": require(self.value < 500_000_000, "LOCK_DOMAIN", "Height enters CLTV timestamp domain")
        else: require(self.value >= 500_000_000, "LOCK_DOMAIN", "Timestamp is implausible")

    def remaining(self, clock: ChainClock):
        if self.domain == "timestamp":
            seconds = max(0, self.value - clock.timestamp)
            return seconds, seconds
        blocks = max(0, self.value - clock.height)
        return blocks * clock.fastest_block_seconds, blocks * clock.slowest_block_seconds

@dataclass(frozen=True)
class SafetyPolicy:
    btx_confirmations: int = 20
    btc_confirmations: int = 6
    # Litecoin targets 150 s blocks; 12 confirmations is about half the time of 6 on Bitcoin.
    ltc_confirmations: int = 12
    settlement_margin_seconds: int = 7200
    reveal_margin_seconds: int = 3600
    max_observation_age_seconds: int = 60
    quote_ttl_seconds: int = 120
    planning_headroom_seconds: int = 600
    require_evm_finalized: bool = True
    # EVM legs settle on the finalized tag. While finality trails the tip by
    # more than this, no new swap is quoted, proposed or accepted.
    max_evm_finality_lag_seconds: int = 3600
    # Finished swaps stay watched for deep reorgs; one of them is re-observed at most this often (0 = every tick).
    terminal_recheck_seconds: int = 60
    # A swap whose chain call failed waits 1, 2, 4 ... up to this many seconds before its next tick (0 = every tick).
    rpc_retry_max_seconds: int = 60

    def __post_init__(self):
        for name in ("btx_confirmations", "btc_confirmations", "ltc_confirmations", "settlement_margin_seconds", "reveal_margin_seconds", "max_observation_age_seconds", "quote_ttl_seconds", "planning_headroom_seconds", "max_evm_finality_lag_seconds"):
            integer(getattr(self, name), lo=1)
        integer(self.terminal_recheck_seconds, lo=0)
        integer(self.rpc_retry_max_seconds, lo=0, hi=3600)
        require(type(self.require_evm_finalized) is bool, "POLICY", "Invalid finality policy")

    def confirmations(self, family):
        if family == "btx": return self.btx_confirmations
        if family == "btc": return self.btc_confirmations
        if family == "ltc": return self.ltc_confirmations
        return 1

    def check_clocks(self, now, *clocks):
        integer(now)
        for c in clocks:
            require(not c.stalled and 0 <= now-c.observed_at <= self.max_observation_age_seconds,
                    "STALE_CHAIN", "Chain observation is stale or stalled")

    def short_lock_horizon_seconds(self):
        # Coordinator plans a six-hour short window, or four reveal margins.
        return max(21600, 4 * self.reveal_margin_seconds)

    def _deadline_slack_seconds(self):
        return self.quote_ttl_seconds + self.planning_headroom_seconds + self.max_observation_age_seconds

    def _worst_horizon_seconds(self, deadline, clock, horizon):
        """Worst-case seconds a planned horizon occupies on this lock domain."""
        if deadline.domain == "timestamp":
            return horizon
        blocks = (horizon + clock.fastest_block_seconds - 1) // clock.fastest_block_seconds
        return blocks * clock.slowest_block_seconds

    def validate_deadlines(self, long, short, clock_a, clock_b, now):
        self.check_clocks(now, clock_a, clock_b)
        a_min, a_max = long.remaining(clock_a)
        _, b_max = short.remaining(clock_b)
        require(a_min >= b_max + self.settlement_margin_seconds, "UNSAFE_TIMEOUT", "Long leg does not conservatively outlive short leg")
        confirm_wait=self.confirmations(clock_b.family)*clock_b.fastest_block_seconds
        # A node that is cut off or stuck stays below the stall limit for a while, and its
        # tip then overstates the time left. Count the time since the tip as already spent.
        left=short.remaining(clock_b)[0]-clock_b.tip_age(now)
        require(left > self.reveal_margin_seconds+confirm_wait, "LATE_REVEAL", "Short leg is too close to expiry")
        # Upper bounds: a taker must not pin maker funds for an arbitrarily long lock.
        # Caps follow the planned short window, stretched by each clock's slowest
        # spacing, plus quote, planning, observation, and confirmation slack.
        horizon = self.short_lock_horizon_seconds()
        slack = self._deadline_slack_seconds()
        short_cap = (self._worst_horizon_seconds(short, clock_b, horizon) + slack
                     + self.confirmations(clock_b.family) * clock_b.slowest_block_seconds)
        require(b_max <= short_cap, "UNSAFE_TIMEOUT", "Short leg lock is too long")
        long_horizon = (self._worst_horizon_seconds(short, clock_b, horizon)
                        + self.settlement_margin_seconds + self.planning_headroom_seconds)
        long_cap = (self._worst_horizon_seconds(long, clock_a, long_horizon) + slack
                    + self.confirmations(clock_a.family) * clock_a.slowest_block_seconds)
        require(a_max <= long_cap, "UNSAFE_TIMEOUT", "Long leg lock is too long")
        return True

@dataclass(frozen=True)
class Mandate:
    principal: str
    asset: str
    max_total_atoms: str
    max_trade_atoms: str
    max_fee_atoms: str
    expires_at: int
    nonce: str

    def __post_init__(self):
        Asset.parse(self.asset)
        require(type(self.principal) is str and 1 <= len(self.principal) <= 128, "PRINCIPAL", "Invalid principal")
        require(atoms(self.max_trade_atoms, positive=True) <= atoms(self.max_total_atoms, positive=True), "MANDATE", "Per-trade cap exceeds total")
        atoms(self.max_fee_atoms)
        integer(self.expires_at, lo=1)
        hex32(self.nonce)

    @property
    def id(self): return digest("BTX/SWAPNET/MANDATE/1", asdict(self))
