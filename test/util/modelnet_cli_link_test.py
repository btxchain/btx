#!/usr/bin/env python3
"""Check where a ModelNet link is written when the CLI and helper have different working directories."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

CLI = Path(__file__).resolve().parents[2] / 'contrib/modelnet/btx-model'
URI = 'btx://fixture'
CARD = {'uri': URI, 'copy_text': URI}
WRITE_CARD = '''\
from pathlib import Path
import sys

path = Path(sys.argv[1])
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(sys.stdin.read(), encoding='utf-8')
'''


class ModelCliLinkTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.caller_dir = root / 'caller'
        self.helper_dir = root / 'helper'
        self.caller_dir.mkdir()
        self.helper_dir.mkdir()
        previous = Path.cwd()
        os.chdir(self.caller_dir)
        self.addCleanup(os.chdir, previous)
        self.cli = runpy.run_path(str(CLI))

    def invoke(self, *args, legacy=False, write_error=None):
        self.calls = []

        def helper(_sock, method, params, **_kwargs):
            self.assertEqual(method, 'exportmodellink')
            self.calls.append((method, params))
            if legacy:
                return None, {'code': 'METHOD_NOT_FOUND'}
            self.assertEqual(params[0], 'fixture')
            result = {'link': CARD}
            if len(params) == 2:
                if write_error is not None:
                    return None, write_error
                subprocess.run(
                    [sys.executable, '-c', WRITE_CARD, params[1]],
                    cwd=self.helper_dir,
                    input=json.dumps(CARD) + '\n',
                    text=True,
                    check=True,
                    timeout=5,
                )
                result.update(path=params[1], written=True)
            return result, None

        self.output = io.StringIO()
        with contextlib.redirect_stdout(self.output):
            with patch.dict(self.cli['main'].__globals__, {
                '_try_rpc': helper,
                '_composed_link_doc': lambda _sock, _ref: CARD,
            }):
                self.cli['main'](['--json', '--socket', 'scratch.sock', 'link', 'fixture', *args])
        return json.loads(self.output.getvalue())

    def assert_stdout(self, *args):
        result = self.invoke(*args)
        self.assertEqual(result['uri'], URI)
        self.assertEqual(self.calls, [('exportmodellink', ['fixture'])])
        self.assertEqual(list(self.caller_dir.iterdir()), [])
        self.assertEqual(list(self.helper_dir.iterdir()), [])

    def assert_export(self, path, *args):
        result = self.invoke(*args)
        expected = self.caller_dir / path
        helper_has_card = (self.helper_dir / path).is_file()
        self.assertTrue(expected.is_file(),
                        f'Caller card missing. Helper reported {result["path"]!r}; '
                        f'card in helper directory: {helper_has_card}.')
        self.assertEqual(json.loads(expected.read_text(encoding='utf-8')), CARD)
        self.assertEqual(result['uri'], URI)
        self.assertTrue(result['written'])
        self.assertEqual(result['path'], os.path.join(self.caller_dir, path))
        self.assertEqual(list(self.helper_dir.iterdir()), [])

    def test_positional_dash_requests_stdout(self):
        self.assert_stdout('-')

    def test_out_dash_requests_stdout(self):
        self.assert_stdout('--out', '-')

    def test_out_equals_dash_requests_stdout(self):
        self.assert_stdout('--out=-')

    def test_stdout_flag_is_unchanged(self):
        self.assert_stdout('--stdout')

    def test_stdout_flag_overrides_explicit_file(self):
        self.assert_stdout('--out', 'unused.btx', '--stdout')

    def test_no_output_operand_uses_native_stdout(self):
        self.assert_stdout()

    def test_positional_path_writes_in_caller_directory(self):
        path = './cards/fixture card.btx'
        self.assert_export(path, path)

    def test_out_path_writes_in_caller_directory(self):
        path = 'cards/fixture.btx'
        self.assert_export(path, '--out', path)

    def test_out_equals_path_writes_in_caller_directory(self):
        path = 'cards/fixture.btx'
        self.assert_export(path, f'--out={path}')

    def test_literal_tilde_in_native_operand_remains_literal(self):
        path = '~/fixture.btx'
        self.assert_export(path, path)

    def test_absolute_output_keeps_its_path(self):
        path = str(self.caller_dir / 'fixture.btx')
        self.assert_export(path, path)

    def test_explicit_write_refusal_does_not_retry_as_stdout(self):
        destination = self.caller_dir / 'occupied.btx'
        destination.mkdir()
        for code, message in (
            ('INVALID_PARAMETER', 'path exists and is not a share file'),
            ('IO', 'write link file'),
        ):
            with self.subTest(code=code):
                with self.assertRaises(SystemExit) as failure:
                    self.invoke('--out', str(destination), write_error={'code': code, 'message': message})
                self.assertEqual(failure.exception.code, 1)
                self.assertIn(message, json.loads(self.output.getvalue())['error'])
                self.assertEqual(self.calls, [('exportmodellink', ['fixture', str(destination)])])
                self.assertTrue(destination.is_dir())
                self.assertEqual(list(destination.iterdir()), [])

    def test_legacy_output_stays_local_and_requires_force_to_replace(self):
        existing = self.caller_dir / 'fixture.btx'
        existing.write_text('existing data', encoding='utf-8')

        with self.assertRaises(SystemExit) as error:
            self.invoke('./fixture.btx', legacy=True)
        self.assertEqual(error.exception.code, 1)
        self.assertEqual(existing.read_text(encoding='utf-8'), 'existing data')

        result = self.invoke('./fixture.btx', '--force', legacy=True)
        self.assertEqual(result['path'], str(existing))
        self.assertEqual(result['next_actions'][0], 'open ./fixture.btx')
        self.assertEqual(json.loads(existing.read_text(encoding='utf-8')), CARD)
        self.assertEqual(list(self.helper_dir.iterdir()), [])

    def test_legacy_output_expands_tilde(self):
        with patch.dict(os.environ, {'HOME': str(self.caller_dir), 'USERPROFILE': str(self.caller_dir)}):
            result = self.invoke('~/fixture.btx', legacy=True)
        expected = self.caller_dir / 'fixture.btx'
        self.assertEqual(result['path'], str(expected))
        self.assertEqual(json.loads(expected.read_text(encoding='utf-8')), CARD)
        self.assertEqual(list(self.helper_dir.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
