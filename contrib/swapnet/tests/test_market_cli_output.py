"""The local receipt destination must be usable before submitting an operation."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


MODULE = Path(__file__).resolve().parents[1] / 'tools' / 'btx_market.py'
spec = importlib.util.spec_from_file_location('btx_market', MODULE)
market = importlib.util.module_from_spec(spec)
spec.loader.exec_module(market)


class MarketOutputTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'receipt'
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()
        self.reply = subprocess.CompletedProcess([], 0, b'private result\n', b'')
        self.run = self.enter_patch(patch.object(market.subprocess, 'run', return_value=self.reply))

    def enter_patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def invoke(self, *extra):
        with contextlib.redirect_stdout(self.stdout), contextlib.redirect_stderr(self.stderr):
            return market.main(['mode', *extra])

    def test_existing_receipt(self):
        self.path.write_text('original')
        with self.assertRaises(FileExistsError):
            self.invoke('--output', str(self.path))
        self.run.assert_not_called()
        self.assertEqual(self.path.read_text(), 'original')

    def test_missing_directory(self):
        with self.assertRaises(FileNotFoundError):
            self.invoke('--output', str(self.path / 'missing'))
        self.run.assert_not_called()

    def test_success(self):
        self.assertEqual(self.invoke('--output', str(self.path)), 0)
        self.run.assert_called_once()
        self.assertEqual(self.path.read_text(encoding='utf-8'), self.reply.stdout.decode('utf-8'))
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode) & 0o077, 0)
        self.assertEqual(self.stdout.getvalue(), str(self.path.resolve()) + '\n')

    def test_saved_result_succeeds_when_console_cannot_encode_path(self):
        folder = self.path.with_name('operator-₿')
        folder.mkdir()
        path = folder / 'receipt'
        argv = [str(MODULE), 'status', '--output', str(path)]
        capture = io.BytesIO()
        with io.TextIOWrapper(capture, encoding='cp1252') as stdout:
            with patch.object(sys, 'argv', argv), contextlib.redirect_stdout(stdout), \
                 contextlib.redirect_stderr(self.stderr), self.assertRaises(SystemExit) as error:
                runpy.run_path(str(MODULE), run_name='__main__')
            stdout.flush()
            self.assertEqual(capture.getvalue(), b'')
        self.run.assert_called_once()
        self.assertEqual(path.read_text(encoding='utf-8'), self.reply.stdout.decode('utf-8'))
        self.assertEqual(error.exception.code, 0)
        self.assertIn('Result saved to the requested --output file', self.stderr.getvalue())

    @unittest.skipUnless(os.name == 'posix', 'renaming open files requires POSIX semantics')
    def test_moved_receipt_during_request(self):
        moved = self.path.with_name('moved')

        def complete(*args, **kwargs):
            self.path.rename(moved)
            return self.reply

        self.run.side_effect = complete
        self.assertNotEqual(self.invoke('--output', str(self.path)), 0)
        self.run.assert_called_once()
        self.assertFalse(self.path.exists())
        self.assertEqual(moved.read_text(), '')
        self.assertEqual(self.stdout.getvalue(), '')
        self.assertIn('operation succeeded', self.stderr.getvalue())

    def test_replaced_receipt_after_write(self):
        replacement = self.path.with_name('other')
        replacement.write_text('keep this receipt')
        other_stat = replacement.stat()
        # Model a replacement immediately after the result has been written.
        def replace_during_flush(fd):
            self.enter_patch(patch.object(Path, 'lstat', return_value=other_stat))

        with patch.object(market.os, 'fsync', side_effect=replace_during_flush):
            self.assertNotEqual(self.invoke('--output', str(self.path)), 0)
        self.run.assert_called_once()
        self.assertTrue(self.path.exists())
        self.assertEqual(replacement.read_text(), 'keep this receipt')
        self.assertEqual(self.stdout.getvalue(), '')
        self.assertIn('operation succeeded', self.stderr.getvalue())

    def test_native_refusal(self):
        self.run.return_value = subprocess.CompletedProcess([], 7, b'', b'mode refused')
        self.assertEqual(self.invoke('--output', str(self.path)), 7)
        self.assertFalse(self.path.exists())
        self.assertIn('mode refused', self.stderr.getvalue())

    def test_save_failure_after_success(self):
        with patch.object(market.os, 'fsync', side_effect=OSError('disk full')):
            self.assertNotEqual(self.invoke('--output', str(self.path)), 0)
        self.run.assert_called_once()
        self.assertFalse(self.path.exists())
        self.assertIn('operation succeeded', self.stderr.getvalue())
        self.assertNotIn('private result', self.stderr.getvalue() + self.stdout.getvalue())

    def test_timeout(self):
        self.run.side_effect = subprocess.TimeoutExpired(['btx-cli'], 180)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.invoke('--output', str(self.path))
        self.assertFalse(self.path.exists())
        self.run.assert_called_once()

    def test_stdout_only(self):
        self.assertEqual(self.invoke(), 0)
        self.assertEqual(self.stdout.getvalue(), self.reply.stdout.decode('utf-8'))


if __name__ == '__main__':
    unittest.main()
