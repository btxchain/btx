# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regression tests for the RPC hash-list producer."""

from contextlib import redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location('linearize_hashes', Path(__file__).with_name('linearize-hashes.py'))
hashes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hashes)


class HashListTest(unittest.TestCase):
    settings = dict(host='localhost', port=0, rpcuser='test', rpcpassword='test',
                    min_height=7, max_height=8, rev_hash_bytes='false')
    first = {'id': 0, 'result': 'ab' * 31 + 'cd'}
    second = {'id': 1, 'result': 'ef' * 32}

    def test_reordered_and_byte_reversed(self):
        output = StringIO()
        with patch.object(hashes.BitcoinRPC, 'execute', return_value=[self.second, self.first]), redirect_stdout(output):
            hashes.get_block_hashes(dict(self.settings, rev_hash_bytes='true'))
        self.assertEqual(output.getvalue().splitlines(), ['cd' + 'ab' * 31, 'ef' * 32])

    def test_later_failure_preserves_only_the_completed_batch(self):
        output = StringIO()
        with patch.object(hashes.BitcoinRPC, 'execute', side_effect=[[self.first], []]), redirect_stdout(output):
            with self.assertRaises(SystemExit) as raised:
                hashes.get_block_hashes(self.settings, max_blocks_per_call=1)
        self.assertNotEqual(raised.exception.code, 0)
        self.assertEqual(output.getvalue().splitlines(), [self.first['result']])

    def test_failed_batch_emits_no_hashes(self):
        for reply in (None, [self.first], [self.first, self.first],
                      [self.first, dict(self.second, id=2)], [self.first, dict(self.second, result='')],
                      [self.first, {'id': 1, 'error': {'code': -8}}]):
            output = StringIO()
            with self.subTest(reply=reply), patch.object(hashes.BitcoinRPC, 'execute', return_value=reply), redirect_stdout(output):
                with self.assertRaises(SystemExit) as raised:
                    hashes.get_block_hashes(self.settings)
                self.assertNotEqual(raised.exception.code, 0)
                self.assertEqual(output.getvalue(), '')


if __name__ == '__main__':
    unittest.main()
