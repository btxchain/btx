"""Directory contacts and pair references. No daemon and no executable quote."""
import unittest
from swapnet.canonical import digest
from swapnet.directory import (DIRECTORY_DOMAIN, MAX_DIRECTORY, MAX_PER_SOURCE, MAX_REFERENCES, UNIT,
                               DirectoryBook, ReferenceBook, VerificationBudget, agreeing_median,
                               coin_atoms, dial_endpoint, dialable_endpoint, https_contact,
                               rate_for_unit, reference_cursor, representative_rate)
from swapnet.errors import SwapError

NETWORK = 'ab' * 32
NOW = 1_700_000_000

def verify(identity, signature, message):
    return signature == 'good:' + identity

def envelope(body, identity='node-a'):
    return {'body': body, 'signature': 'good:' + identity}

def directory(identity='node-a', sequence=1, endpoint='node.example:8333', url='', expires=NOW + 100):
    body = {'version': 1, 'network': NETWORK, 'identity': identity, 'sequence': sequence,
            'issued_at': NOW, 'expires_at': expires, 'endpoint': endpoint, 'url': url}
    return envelope(body, identity)

class DirectoryReferenceTests(unittest.TestCase):
    def test_https_contact_and_public_endpoint(self):
        self.assertEqual(https_contact('https://node.example/swap'), 'https://node.example/swap')
        self.assertEqual(dial_endpoint('node.example:8333'), 'node.example:8333')
        for value in ('http://node.example', 'https://127.0.0.1', 'https://10.1.1.1', 'https://localhost/x'):
            with self.assertRaises(SwapError):
                https_contact(value)
        for value in ('127.0.0.1:8333', '10.0.0.8:8333', '192.168.0.2:8333', 'localhost:8333',
                      '224.0.0.1:8333', '127.1:8333', 'metadata.google.internal:80',
                      '\u0435xample.com:8333'):
            with self.assertRaises(SwapError):
                dial_endpoint(value)
        self.assertTrue(dialable_endpoint('8.8.8.8:8333'))
        self.assertFalse(dialable_endpoint('node.example:8333'))
        self.assertFalse(dialable_endpoint('224.0.0.1:8333'))

    def test_bracketed_ipv6_contacts_are_accepted(self):
        self.assertEqual(dial_endpoint('[2606:4700:4700::1111]:8333'), '[2606:4700:4700::1111]:8333')
        self.assertTrue(dialable_endpoint('[2606:4700:4700::1111]:8333'))
        for value in ('https://[2606:4700:4700::1111]/swap', 'https://[2606:4700:4700::1111]:8443/swap'):
            self.assertEqual(https_contact(value), value)

    def test_unbracketed_or_zoned_ipv6_is_refused(self):
        # btxd's host:port reader takes an unbracketed 2606:4700:4700::1111:8333
        # as one address on its default port, so only [address]:port names IPv6.
        for value in ('2606:4700:4700::1111:8333', '[2606:4700:4700::1111]', '[::1]:8333', '[fe80::1]:8333',
                      '[fc00::1]:8333', '[::ffff:127.0.0.1]:8333', '[node.example]:8333', '[8.8.8.8]:8333'):
            with self.assertRaises(SwapError):
                dial_endpoint(value)
            self.assertFalse(dialable_endpoint(value))
        for value in ('https://2606:4700:4700::1111:8443/swap', 'https://[::1]/swap', 'https://[node.example]/swap',
                      'https://[2606:4700:4700::1111%25eth0]/swap', 'https://[2606:4700:4700::1111%eth0]:8443/swap'):
            with self.assertRaises(SwapError):
                https_contact(value)

    def test_directory_rejects_a_signature_for_another_identity(self):
        book = DirectoryBook()
        stolen = directory('node-b')
        stolen['signature'] = 'good:node-a'
        with self.assertRaises(SwapError):
            book.ingest(stolen, NETWORK, NOW, verify)
        self.assertEqual(book.count(NOW), 0)

    def test_directory_keeps_a_newer_signed_contact(self):
        book = DirectoryBook()
        book.ingest(directory(sequence=1), NETWORK, NOW, verify)
        self.assertIsNone(book.ingest(directory(sequence=1, url='https://node.example/a'), NETWORK, NOW, verify))
        body = book.ingest(directory(sequence=2, url='https://node.example/a', endpoint=''), NETWORK, NOW, verify)
        self.assertEqual(body['url'], 'https://node.example/a')
        self.assertEqual(book.live(NOW)[0]['body']['sequence'], 2)
        again = DirectoryBook(book.watermarks)
        self.assertIsNone(again.ingest(directory(sequence=2, url='https://node.example/a', endpoint=''), NETWORK, NOW, verify))

    def test_one_outlier_does_not_set_the_rate(self):
        self.assertIsNone(agreeing_median([100, 100, 100000]))
        self.assertEqual(agreeing_median([98, 100, 102, 100000]), 100)

    def test_reference_is_one_vote_per_identity(self):
        book = ReferenceBook()
        sell = 'btx:' + NETWORK + ':0:native'
        buy = 'btc:' + 'cd' * 32 + ':0:native'
        def record(identity, buy_atoms, sequence=1, genesis=None):
            other = buy if genesis is None else 'btc:' + genesis + ':0:native'
            body = {'version': 1, 'network': NETWORK, 'identity': identity, 'sequence': sequence,
                    'issued_at': NOW, 'expires_at': NOW + 100, 'sell_asset': sell, 'buy_asset': other,
                    'sell_atoms': UNIT, 'buy_atoms': buy_atoms}
            return envelope(body, identity)
        book.ingest(record('a', '100'), NETWORK, NOW, verify)
        book.ingest(record('b', '102'), NETWORK, NOW, verify)
        book.ingest(record('c', '99'), NETWORK, NOW, verify)
        book.ingest(record('d', '100000'), NETWORK, NOW, verify)
        votes = book.votes(NOW)[(sell, buy)]
        self.assertEqual(len(votes), 4)
        self.assertEqual(agreeing_median(list(votes.values())), 100)
        self.assertEqual(rate_for_unit(UNIT, '100'), 100)
        self.assertEqual(representative_rate([
            {'sell_atoms': '1', 'buy_atoms': '999999'},
            {'sell_atoms': UNIT, 'buy_atoms': '50'}]), 50)
        self.assertIsNone(representative_rate([{'sell_atoms': '1', 'buy_atoms': '5'}]))
        self.assertEqual(reference_cursor(record('a', '100')['body']),
                         'a\n' + sell + '\n' + buy)
        second = book.live(NOW, after=reference_cursor(record('a', '100')['body']))
        self.assertNotIn('a', [row['body']['identity'] for row in second])
        capped = ReferenceBook()
        for i in range(8):
            capped.ingest(record('solo', '100', sequence=1, genesis=format(i, '064x')), NETWORK, NOW, verify)
        with self.assertRaises(SwapError):
            capped.ingest(record('solo', '100', sequence=1, genesis=format(8, '064x')), NETWORK, NOW, verify)
        wedged = ReferenceBook()
        for i in range(MAX_REFERENCES):
            genesis = format(i, '064x')
            other = 'btc:' + genesis + ':0:native'
            wedged.watermarks['old' + str(i) + '\n' + sell + '\n' + other] = {'sequence': 1, 'expires_at': NOW - 1}
        wedged.ingest(record('fresh', '100'), NETWORK, NOW, verify)
        self.assertIn('fresh', {identity for identity, _, _ in wedged.records})
        self.assertEqual(digest(DIRECTORY_DOMAIN, {'version': 1}), digest(DIRECTORY_DOMAIN, {'version': 1}))

ETH = 'evm:' + 'ab' * 32 + ':1:native'
TOKEN = 'evm:' + 'ab' * 32 + ':1:0x' + '11' * 20
BTX = 'btx:' + NETWORK + ':0:native'
LTC = 'ltc:' + 'cd' * 32 + ':0:native'


class DirectoryPolicyTest(unittest.TestCase):
    def test_whole_coin_units_and_old_evm_reference_rejected(self):
        self.assertEqual(coin_atoms(BTX), 10 ** 8)
        self.assertEqual(coin_atoms('btc:' + '2' * 64 + ':0:native'), 10 ** 8)
        self.assertEqual(coin_atoms(LTC), 10 ** 8)
        self.assertEqual(coin_atoms(ETH), 10 ** 18)
        with self.assertRaises(SwapError):
            coin_atoms(TOKEN)
        book = ReferenceBook()
        old = {'version': 1, 'network': NETWORK, 'identity': 'eth-maker', 'sequence': 1,
               'issued_at': NOW, 'expires_at': NOW + 100, 'sell_asset': ETH, 'buy_asset': BTX,
               'sell_atoms': UNIT, 'buy_atoms': '100'}
        with self.assertRaises(SwapError) as raised:
            book.ingest(envelope(old, 'eth-maker'), NETWORK, NOW, verify)
        self.assertEqual(raised.exception.code, 'REFERENCE_UNIT')
        self.assertEqual(book.watermarks, {})
        current = {**old, 'sell_atoms': str(10 ** 18)}
        body = book.ingest(envelope(current, 'eth-maker'), NETWORK, NOW, verify)
        self.assertEqual(book.records[('eth-maker', ETH, BTX)]['rate'], 100)
        self.assertEqual(body['sell_atoms'], str(10 ** 18))
        btx = {'version': 1, 'network': NETWORK, 'identity': 'btx-maker', 'sequence': 1,
               'issued_at': NOW, 'expires_at': NOW + 100, 'sell_asset': BTX,
               'buy_asset': 'btc:' + '2' * 64 + ':0:native', 'sell_atoms': UNIT, 'buy_atoms': '100'}
        self.assertEqual(book.ingest(envelope(btx, 'btx-maker'), NETWORK, NOW, verify)['sell_atoms'], UNIT)

    def test_source_share_survives_reconnect_and_keeps_watermark(self):
        book = DirectoryBook()
        for index in range(MAX_PER_SOURCE):
            book.ingest(directory(f'a{index}', endpoint=f'a{index}.example:8333'), NETWORK, NOW, verify, source='group-a')
        with self.assertRaises(SwapError):
            book.ingest(directory('a-extra', endpoint='extra.example:8333'), NETWORK, NOW, verify, source='group-a')
        book.ingest(directory('from-b', endpoint='b.example:8333'), NETWORK, NOW, verify, source='group-b')
        self.assertIn('from-b', book.records)
        calls = []
        def counting(identity, signature, message):
            calls.append(identity)
            return verify(identity, signature, message)
        self.assertIsNone(book.ingest(directory('a0', endpoint='a0.example:8333'), NETWORK, NOW, counting, source='group-a'))
        self.assertEqual(calls, [])

    def test_full_cache_evicts_a_remote_share_and_reserves_local(self):
        book = DirectoryBook()
        for source in ('a', 'b', 'c', 'd'):
            for index in range(MAX_PER_SOURCE):
                book.ingest(directory(source + str(index), endpoint=f'{source}{index}.example:8333'),
                            NETWORK, NOW, verify, source='group-' + source)
        self.assertEqual(len(book.records), MAX_DIRECTORY)
        before = set(book.records)
        book.ingest(directory('newcomer', endpoint='new.example:8333'), NETWORK, NOW, verify, source='group-e')
        gone = before - set(book.records)
        self.assertEqual(len(gone), 1)
        victim = gone.pop()
        self.assertTrue(victim.startswith('a'))
        self.assertEqual(book.watermarks[victim]['sequence'], 1)
        self.assertNotIn(victim, book.records)
        self.assertIsNone(book.ingest(directory(victim, endpoint=victim + '.example:8333'), NETWORK, NOW, verify, source='group-a'))
        book.ingest(directory('self', endpoint='self.example:8333'), NETWORK, NOW, verify, source='local', local=True)
        self.assertTrue(book.records['self']['local'])
        with self.assertRaises(SwapError):
            book.ingest(directory('self-2', sequence=1, endpoint='self2.example:8333'), NETWORK, NOW, verify, local=True)

    def test_invalid_higher_sequence_does_not_poison_the_watermark(self):
        book = DirectoryBook()
        book.ingest(directory('node-a'), NETWORK, NOW, verify)
        bad = directory('node-a', sequence=2)
        bad['signature'] = 'bad'
        with self.assertRaises(SwapError):
            book.ingest(bad, NETWORK, NOW, verify)
        self.assertEqual(book.watermarks['node-a']['sequence'], 1)
        self.assertEqual(book.ingest(directory('node-a', sequence=2), NETWORK, NOW, verify)['sequence'], 2)

    def test_equal_sequence_migration_stays_rejected(self):
        book = DirectoryBook({'node-a': {'sequence': 1, 'expires_at': NOW + 100}})
        self.assertIsNone(book.ingest(directory('node-a'), NETWORK, NOW, verify))
        self.assertNotIn('node-a', book.records)
        self.assertEqual(book.ingest(directory('node-a', sequence=2), NETWORK, NOW, verify)['sequence'], 2)

    def test_verification_budget(self):
        budget = VerificationBudget()
        for _ in range(32):
            budget.charge('source-a', NOW)
        with self.assertRaises(SwapError):
            budget.charge('source-a', NOW)
        for step in range(1, 4):
            for _ in range(32):
                budget.charge('source-a', NOW + 15 * step)
        with self.assertRaises(SwapError):
            budget.charge('source-a', NOW + 45)
        other = VerificationBudget()
        for source in range(4):
            for _ in range(32):
                other.charge(f's{source}', NOW)
        with self.assertRaises(SwapError):
            other.charge('overflow', NOW)
        wide = VerificationBudget()
        wide.sources = {f'g{source}': [NOW] for source in range(1024)}
        with self.assertRaises(SwapError):
            wide.charge('g-extra', NOW)
        wide.charge('later', NOW + 60)

    def test_directory_rejects_hex_and_numeric_tld_hosts(self):
        for ep in [
            '0x7f.0.0.1:8333',
            '0x7f.0x00.0x00.0x01:8333',
            '127.1:8333',
            '0177.0.0.1:8333',
            '169.254.43518:80',
            'node.123:8333',
        ]:
            with self.subTest(endpoint=ep):
                with self.assertRaises(SwapError):
                    dial_endpoint(ep)
        for url in [
            'https://0x7f.0.0.1/contact',
            'https://0x7f.0x00.0x00.0x01/contact',
            'https://node.123/contact',
        ]:
            with self.subTest(url=url):
                with self.assertRaises(SwapError):
                    https_contact(url)
        self.assertEqual(dial_endpoint('swap.example.org:29447'), 'swap.example.org:29447')
        self.assertEqual(https_contact('https://swap.example.org/contact'), 'https://swap.example.org/contact')

if __name__ == '__main__':
    unittest.main()
