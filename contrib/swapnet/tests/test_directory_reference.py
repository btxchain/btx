"""Directory contacts and pair references. No daemon and no executable quote."""
import unittest
from swapnet.canonical import digest
from swapnet.directory import (DIRECTORY_DOMAIN, UNIT, DirectoryBook, ReferenceBook,
                               agreeing_median, dial_endpoint, https_contact, rate_for_unit,
                               representative_rate)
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
        for value in ('127.0.0.1:8333', '10.0.0.8:8333', '192.168.0.2:8333', 'localhost:8333'):
            with self.assertRaises(SwapError):
                dial_endpoint(value)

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
        def record(identity, buy_atoms, sequence=1):
            body = {'version': 1, 'network': NETWORK, 'identity': identity, 'sequence': sequence,
                    'issued_at': NOW, 'expires_at': NOW + 100, 'sell_asset': sell, 'buy_asset': buy,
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
        self.assertEqual(digest(DIRECTORY_DOMAIN, {'version': 1}), digest(DIRECTORY_DOMAIN, {'version': 1}))

if __name__ == '__main__':
    unittest.main()
