"""Directory contacts and pair references. No daemon and no executable quote."""
import unittest
from swapnet.canonical import digest
from swapnet.directory import (DIRECTORY_DOMAIN, MAX_DIRECTORY, MAX_DIRECTORY_PER_SOURCE, MAX_REFERENCES,
                               MAX_REFERENCES_PER_SOURCE, UNIT, DirectoryBook, ReferenceBook,
                               agreeing_median, dial_endpoint, dialable_endpoint, https_contact,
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

    def test_one_peer_fills_only_its_share_of_the_directory(self):
        # Identities are free keys. One sending peer may add only its share,
        # so it cannot fill the book against every other peer.
        book = DirectoryBook()
        for i in range(MAX_DIRECTORY_PER_SOURCE):
            self.assertIsNotNone(book.ingest(directory(f'flood-{i}'), NETWORK, NOW, verify, source=1))
        with self.assertRaisesRegex(SwapError, 'share'):
            book.ingest(directory('flood-extra'), NETWORK, NOW, verify, source=1)
        self.assertIsNotNone(book.ingest(directory('honest'), NETWORK, NOW, verify, source=2))
        # A newer record of an identity it already added is not a new entry.
        self.assertIsNotNone(book.ingest(directory('flood-0', sequence=2), NETWORK, NOW, verify, source=1))

    def test_a_full_directory_still_takes_this_nodes_own_record(self):
        book = DirectoryBook()
        for i in range(MAX_DIRECTORY):
            book.ingest(directory(f'peer-{i}'), NETWORK, NOW, verify, source=i // MAX_DIRECTORY_PER_SOURCE)
        with self.assertRaisesRegex(SwapError, 'full'):
            book.ingest(directory('late'), NETWORK, NOW, verify, source=99)
        self.assertIsNotNone(book.ingest(directory('own'), NETWORK, NOW, verify))
        self.assertIn('own', book.records)

    def test_one_peer_fills_only_its_share_of_the_references(self):
        book = ReferenceBook()
        sell = 'btx:' + NETWORK + ':0:native'
        def record(identity, source_genesis='cd' * 32):
            body = {'version': 1, 'network': NETWORK, 'identity': identity, 'sequence': 1,
                    'issued_at': NOW, 'expires_at': NOW + 100, 'sell_asset': sell,
                    'buy_asset': 'btc:' + source_genesis + ':0:native', 'sell_atoms': UNIT, 'buy_atoms': '100'}
            return envelope(body, identity)
        for i in range(MAX_REFERENCES_PER_SOURCE):
            book.ingest(record(f'flood-{i}'), NETWORK, NOW, verify, source=1)
        with self.assertRaisesRegex(SwapError, 'share'):
            book.ingest(record('flood-extra'), NETWORK, NOW, verify, source=1)
        self.assertIsNotNone(book.ingest(record('honest'), NETWORK, NOW, verify, source=2))
        for i in range(MAX_REFERENCES_PER_SOURCE + 1, MAX_REFERENCES):
            book.ingest(record(f'other-{i}'), NETWORK, NOW, verify, source=10 + i // MAX_REFERENCES_PER_SOURCE)
        self.assertEqual(len(book.records), MAX_REFERENCES)
        with self.assertRaisesRegex(SwapError, 'full'):
            book.ingest(record('late'), NETWORK, NOW, verify, source=99)
        self.assertIsNotNone(book.ingest(record('own'), NETWORK, NOW, verify))

if __name__ == '__main__':
    unittest.main()
