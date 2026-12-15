#!/usr/bin/env python3
"""Check output routing before a helper receives a ModelNet link request."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

CLI = Path(__file__).resolve().parents[2] / 'contrib/modelnet/btx-model'
URI = 'btx://fixture'


class ModelCliLinkTest(unittest.TestCase):
    def invoke(self, *args):
        cli = runpy.run_path(str(CLI))
        calls = []

        def helper(_sock, method, params):
            calls.append((method, params))
            return {'link': {'uri': URI, 'copy_text': URI}}, None

        with contextlib.redirect_stdout(io.StringIO()) as output:
            with patch.dict(cli['main'].__globals__, {'_rpc_any': helper}):
                cli['main'](['--json', 'link', 'fixture', *args])
        return json.loads(output.getvalue()), calls

    def test_positional_dash_requests_stdout(self):
        result, calls = self.invoke('-')
        self.assertEqual(result['uri'], URI)
        self.assertEqual(calls, [('exportmodellink', [['fixture']])])

    def test_out_dash_requests_stdout(self):
        result, calls = self.invoke('--out', '-')
        self.assertEqual(result['uri'], URI)
        self.assertEqual(calls, [('exportmodellink', [['fixture']])])

    def test_stdout_flag_is_unchanged(self):
        result, calls = self.invoke('--stdout')
        self.assertEqual(result['uri'], URI)
        self.assertEqual(calls, [('exportmodellink', [['fixture']])])

    def test_named_file_still_reaches_native_export(self):
        result, calls = self.invoke('./fixture.btx')
        self.assertEqual(result['uri'], URI)
        self.assertEqual(calls, [('exportmodellink', [['fixture', './fixture.btx'], ['fixture']])])


if __name__ == '__main__':
    unittest.main()
