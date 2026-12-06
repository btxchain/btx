"""Exercise the operator's ETH withdrawal retry against local, scripted RPC replies."""
from dataclasses import asdict

import pytest

from swapnet.application import Application
from swapnet.authorization import Principal
from swapnet.errors import RPCTransportTimeout, SwapError
from swapnet.evm import abi_word, address_bytes, calldata, keccak256
from swapnet.evm_driver import ZERO
from swapnet.terms import Agreement, LegTerms
from test_driver_rpc_failures import CONTRACT, GENESIS, ChainRPC, driver_for
from test_execution_v2 import A, NETWORK, pair  # noqa: F401 (pytest fixture)


SWAP_ID = '31' * 32
FUNDING_ID = '0x' + '32' * 32
PEER_ACCOUNT = '0x' + '33' * 20
HASHLOCK = '34' * 32
AMOUNT = 100_000_000
WITHDRAW_CAP = 110_000
OWNER = Principal('alice', True)


def block(number):
    return {'number': hex(number), 'hash': f'0x{number:064x}', 'baseFeePerGas': '0x1'}


class WithdrawalRPC(ChainRPC):
    def __init__(self):
        super().__init__('evm')
        self.credit = AMOUNT
        self.nonce = 0
        self.priority = 1
        self.receipts = {}
        self.withdrawal_history = []
        self.accepted = []
        self.interrupt_send = False

    def __call__(self, method, *args):
        if method == 'eth_getBlockByNumber' and args[0] != '0x0':
            tag, full = args
            assert full is False
            if tag == 'finalized':
                return block(5)
            if tag == 'latest':
                return block(6)
            return block(int(tag, 16))
        if method == 'eth_getCode' and args[1] in {'0x5', '0x6'}:
            assert args[0] == CONTRACT
            return super().__call__(method, CONTRACT, 'latest')
        if method == 'eth_getTransactionCount':
            account, tag = args
            assert account == self.beneficiary and tag in {'pending', '0x5', '0x6'}
            return hex(self.nonce)
        if method == 'eth_getBalance':
            assert args == (self.beneficiary, 'pending')
            return hex(10**9)
        if method == 'eth_maxPriorityFeePerGas':
            return hex(self.priority)
        if method == 'eth_estimateGas':
            assert args == ({'from': self.beneficiary, 'to': CONTRACT,
                             'value': '0x0', 'data': self.withdraw_call},)
            return hex(17_500)
        if method == 'eth_getTransactionByHash':
            txid, = args
            return {'hash': txid} if txid in self.accepted else None
        if method == 'eth_sendRawTransaction':
            raw, = args
            self.sends.append(raw)
            if self.interrupt_send:
                raise RPCTransportTimeout()
            txid = '0x' + keccak256(bytes.fromhex(raw[2:])).hex()
            assert txid not in self.accepted
            self.accepted.append(txid)
            return txid
        if method == 'eth_getTransactionReceipt':
            txid, = args
            return self.receipts.get(txid)
        if method == 'eth_call':
            call, tag = args
            assert call['to'] == CONTRACT and tag in {'0x5', '0x6'}
            if call['data'] == self.credit_call:
                return hex(self.credit)
            assert call['data'] == self.lock_call
            return self.lock_state
        if method == 'eth_getLogs':
            assert args == ({
                'address': CONTRACT, 'fromBlock': '0x2', 'toBlock': '0x6',
                'topics': ['0x' + keccak256(b'Withdrawn(address,address,address,uint256)').hex(),
                           '0x' + abi_word(address_bytes(self.beneficiary)).hex(),
                           '0x' + abi_word(address_bytes(ZERO)).hex()],
            },)
            return self.withdrawal_history
        return super().__call__(method, *args)

    def record_receipt(self, txid, number, status):
        self.receipts[txid] = {'transactionHash': txid, 'status': hex(status),
                               'blockNumber': hex(number), 'blockHash': block(number)['hash'],
                               'gasUsed': hex(21_000), 'effectiveGasPrice': '0x2'}


class Withdrawal:
    def __init__(self, pair, refund):
        self.pair = pair
        self.refund = refund
        self.rpc = WithdrawalRPC()
        self.open()
        role = 'refund' if refund else 'claim'
        self.key = self.driver.new_key(role)
        local = self.key['public']
        claim, refund_to = (PEER_ACCOUNT, local) if refund else (local, PEER_ACCOUNT)
        deadline = pair.time() + 7200
        asset = f'evm:{GENESIS}:1337:native'
        self.terms = LegTerms(asset, str(AMOUNT), HASHLOCK, claim, refund_to, claim, refund_to,
                              'timestamp', deadline, self.driver.commitment(HASHLOCK, claim, refund_to, deadline),
                              str(WITHDRAW_CAP * 2), str(WITHDRAW_CAP * 2))
        ref = self.driver.reference(SWAP_ID, self.terms, FUNDING_ID)
        self.rpc.beneficiary = local
        self.rpc.withdraw_call = '0x' + calldata('withdrawAmount(address,address,uint256)',
                                                address_bytes(ZERO), address_bytes(local), AMOUNT).hex()
        self.rpc.credit_call = '0x' + calldata('credits(address,address)',
                                               address_bytes(local), address_bytes(ZERO)).hex()
        self.rpc.lock_call = '0x' + calldata('getSwap(bytes32)', bytes.fromhex(ref['lock_id'])).hex()
        self.rpc.lock_state = '0x' + (
            bytes.fromhex(HASHLOCK) + abi_word(address_bytes(ZERO)) + abi_word(address_bytes(refund_to))
            + abi_word(address_bytes(claim)) + abi_word(AMOUNT) + abi_word(deadline)
            + abi_word(3 if refund else 2)
        ).hex()
        self.rpc.record_receipt(FUNDING_ID, 2, 1)
        self.rpc.receipts[FUNDING_ID]['logs'] = [{
            'address': CONTRACT,
            'topics': ['0x' + keccak256(b'Locked(bytes32,bytes32,address,address,address,uint256,uint64)').hex(),
                       '0x' + ref['lock_id']],
        }]
        btx = LegTerms(A, '1000000', HASHLOCK, 'claim-key', 'refund-key', 'claim-payout',
                       'refund-payout', 'height', 100, 'commitment', '10', '10')
        legs = (self.terms, btx) if refund else (btx, self.terms)
        agreement = Agreement(NETWORK, '35' * 32, 'alice', 'bob', '36' * 32, *legs)
        self.journal.save(SWAP_ID, {'principal': 'alice', 'peer': 'bob', 'stage': 'withdrawing',
                                   'role': 'initiator', 'agreement_id': agreement.id,
                                   'agreement': asdict(agreement), 'last_action': 'refunded' if refund else 'complete',
                                   'refs': {'a' if refund else 'b': ref}, 'keys': {role: self.key}})
        assert self.poll() is False
        self.original, = self.operations()
        self.original_nonces = self.nonces()

    def open(self):
        _, self.journal, auth, coordinator = self.pair.nodes['alice']
        self.driver = driver_for('evm', self.rpc, self.journal)
        self.driver.vault = coordinator.vault
        coordinator.drivers[self.driver.asset.id] = self.driver
        self.app = object.__new__(Application)
        self.app.authority = auth
        self.app.coordinator = coordinator

    def restart(self):
        self.pair.restart('alice')
        self.open()

    def finalized_failure(self):
        self.rpc.record_receipt(self.original['txid'], 4, 0)
        self.rpc.nonce = 1

    def poll(self):
        return self.driver.ensure_withdrawal(SWAP_ID, self.terms, self.key, refund=self.refund)

    def retry(self, principal=OWNER, txid=None):
        return self.app.rpc(principal, 'resumeswap', {
            'swap_id': SWAP_ID, 'failed_withdrawal_txid': txid or self.original['txid'],
        })['withdrawal_retry_txid']

    def operations(self):
        return self.journal.operations(SWAP_ID, private=True)

    def nonces(self):
        return self.journal.store.db.execute('SELECT nonce, operation FROM sn_nonces ORDER BY nonce').fetchall()

    def refuses_retry(self, code, **kwargs):
        with pytest.raises(SwapError) as raised:
            self.retry(**kwargs)
        assert raised.value.code == code
        assert self.operations() == [self.original]
        assert self.nonces() == self.original_nonces
        assert self.rpc.sends == [self.original['raw']]


@pytest.mark.parametrize('refund', [False, True], ids=['claim-credit', 'refund-credit'])
def test_owner_retries_the_same_credit_once_after_restart(pair, refund):
    withdrawal = Withdrawal(pair, refund)
    withdrawal.finalized_failure()
    withdrawal.restart()
    with pytest.raises(SwapError) as raised:
        withdrawal.poll()
    assert raised.value.code == 'WITHDRAW_REVERTED'
    assert withdrawal.operations() == [withdrawal.original]
    assert withdrawal.rpc.credit == AMOUNT

    txid = withdrawal.retry()
    original, retry = withdrawal.operations()
    assert original == withdrawal.original
    assert retry['txid'] == txid != original['txid']
    assert retry['metadata']['retry_of'] == original['txid']
    for field in ('sender', 'to', 'value', 'data', 'key_handle'):
        assert retry['metadata'][field] == original['metadata'][field]
    assert retry['metadata']['nonce'] == original['metadata']['nonce'] + 1
    assert 42_000 + int(retry['metadata']['fee_atoms']) <= WITHDRAW_CAP
    assert withdrawal.poll() is False

    withdrawal.rpc.record_receipt(txid, 5, 1)
    withdrawal.rpc.credit = 0
    withdrawal.restart()
    assert withdrawal.poll() is True
    assert withdrawal.retry() == txid
    assert withdrawal.operations() == [original, retry]
    assert withdrawal.rpc.sends == [original['raw'], retry['raw']]
    assert len(withdrawal.nonces()) == 2
    assert withdrawal.journal.store.verify_audit()


@pytest.mark.parametrize('receipt', ['pending', 'unfinalized', 'noncanonical', 'successful'])
def test_original_must_be_a_canonical_finalized_revert(pair, receipt):
    withdrawal = Withdrawal(pair, False)
    if receipt != 'pending':
        withdrawal.finalized_failure()
        row = withdrawal.rpc.receipts[withdrawal.original['txid']]
        if receipt == 'unfinalized':
            row.update(blockNumber='0x6', blockHash=block(6)['hash'])
        elif receipt == 'noncanonical':
            row['blockHash'] = block(3)['hash']
        elif receipt == 'successful':
            row['status'] = '0x1'
    withdrawal.refuses_retry('WITHDRAW_NOT_FINAL')


def test_retry_requires_owner_and_original_txid(pair):
    withdrawal = Withdrawal(pair, False)
    withdrawal.finalized_failure()
    withdrawal.refuses_retry('OWNER_REQUIRED', principal=Principal('alice'))
    withdrawal.refuses_retry('WITHDRAW_SCOPE', txid='0x' + '99' * 32)


def test_retry_needs_exact_failed_gas_and_fits_remaining_cap(pair):
    withdrawal = Withdrawal(pair, False)
    withdrawal.finalized_failure()
    row = withdrawal.rpc.receipts[withdrawal.original['txid']]
    original_price = row.pop('effectiveGasPrice')
    withdrawal.refuses_retry('WITHDRAW_FEE_UNKNOWN')
    row['effectiveGasPrice'] = original_price
    withdrawal.rpc.priority = 2  # 84,000 fits 110,000, but not the 68,000 remaining.
    withdrawal.refuses_retry('FEE_CAP')


def test_retry_needs_credit_from_the_original_lock(pair):
    withdrawal = Withdrawal(pair, False)
    withdrawal.finalized_failure()
    withdrawal.rpc.credit += 1
    withdrawal.refuses_retry('WITHDRAW_CREDIT_UNKNOWN')
    withdrawal.rpc.credit = AMOUNT
    withdrawal.rpc.withdrawal_history = [{'transactionHash': '0x' + '98' * 32}]
    withdrawal.refuses_retry('WITHDRAW_CREDIT_UNKNOWN')


def test_restart_revalidates_and_reuses_a_prepared_retry(pair):
    withdrawal = Withdrawal(pair, False)
    withdrawal.finalized_failure()
    withdrawal.rpc.interrupt_send = True
    with pytest.raises(RPCTransportTimeout):
        withdrawal.retry()
    original, retry = withdrawal.operations()
    assert retry['state'] == 'prepared'
    assert withdrawal.rpc.accepted == [original['txid']]

    withdrawal.restart()
    assert withdrawal.retry() == retry['txid']
    withdrawal.rpc.interrupt_send = False
    row = withdrawal.rpc.receipts[original['txid']]
    canonical_hash = row['blockHash']
    row['blockHash'] = block(3)['hash']
    with pytest.raises(SwapError) as raised:
        withdrawal.poll()
    assert raised.value.code == 'WITHDRAW_NOT_FINAL'
    assert withdrawal.operations() == [original, retry]
    assert withdrawal.rpc.accepted == [original['txid']]

    row['blockHash'] = canonical_hash
    assert withdrawal.poll() is False
    assert withdrawal.poll() is False
    assert withdrawal.operations() == [original, {**retry, 'state': 'broadcast'}]
    assert withdrawal.rpc.accepted == [original['txid'], retry['txid']]
    assert withdrawal.rpc.sends == [original['raw'], retry['raw'], retry['raw']]
    assert len(withdrawal.nonces()) == 2
