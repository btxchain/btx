"""Acceptance reports must never turn missing or skipped execution into success."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ENTRY=Path(__file__).resolve().parents[1]/'tools'/'run_acceptance.py'
spec=importlib.util.spec_from_file_location('cryptocore_acceptance',ENTRY)
runner=importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class AcceptanceRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)

    def test_strict_mode_cannot_hide_environment_skip(self):
        stages=[{'status':'PASS','cases':[{'id':'real-test','status':'PASS'},
                                        {'id':'socket-test','status':'SKIP'}]}]
        self.assertEqual(runner.result_status(stages,[],False),('PASS_WITH_ENVIRONMENT_GATES',0))
        self.assertEqual(runner.result_status(stages,[],True),('FAIL_ENVIRONMENT_GATES',2))
        self.assertEqual(runner.result_status([{'status':'FAIL'}],[],False),('FAIL',1))
        self.assertEqual(runner.result_status([{'status':'PASS'}],['unverified source'],True),('FAIL_ENVIRONMENT_GATES',2))
        self.assertEqual(runner.result_status([{'status':'PASS'}],[],True),('PASS_SOFTWARE_INTEGRATION',0))

    def test_junit_mixed_results_and_empty_result(self):
        path=self.root/'results.xml'
        path.write_text('<testsuites><testsuite><testcase name="passed"/>'
                        '<testcase name="skipped"><skipped message="requires isolated runner"/></testcase>'
                        '<testcase name="failed"><failure>mismatch</failure></testcase></testsuite></testsuites>')
        cases=runner.parse_junit(path)
        self.assertEqual([x['status'] for x in cases],['PASS','SKIP','FAIL'])
        self.assertIn('isolated runner',cases[1]['reason'])
        path.write_text('<testsuites/>')
        with self.assertRaises(runner.AcceptanceError):runner.parse_junit(path)

    def test_command_failure_cannot_be_downgraded_to_skip(self):
        stage={'status':'FAIL','exit_code':2}
        runner.Runner.cases(None,stage,[{'status':'SKIP'}])
        self.assertEqual(stage['status'],'FAIL')

    def manifest(self):
        source=self.root/'source';source.mkdir()
        (source/'unit.cpp').write_text('public source')
        (source/'alias.cpp').symlink_to('unit.cpp')
        data={'commit':runner.BASELINE,'provenance':'explicit test fixture','files':{
            'unit.cpp':hashlib.sha256(b'public source').hexdigest(),
            'alias.cpp':{'type':'symlink','target':'unit.cpp'}}}
        manifest=self.root/'manifest.json';manifest.write_text(json.dumps(data))
        return source,manifest,data

    def test_complete_manifest_preserves_upstream_symlink_identity(self):
        source,manifest,_=self.manifest()
        self.assertEqual(runner.source_manifest(source,manifest)['files_verified'],2)
        (source/'alias.cpp').unlink();(source/'alias.cpp').write_text('public source')
        with self.assertRaises(runner.AcceptanceError):runner.source_manifest(source,manifest)

    def test_baseline_extra_modified_and_outside_files_rejected(self):
        source,manifest,data=self.manifest()
        (source/'extra.cpp').write_text('unexpected source')
        with self.assertRaises(runner.AcceptanceError):runner.source_manifest(source,manifest)
        (source/'extra.cpp').unlink();(source/'unit.cpp').write_text('changed source')
        with self.assertRaises(runner.AcceptanceError):runner.source_manifest(source,manifest)
        (source/'unit.cpp').write_text('public source');(source/'alias.cpp').unlink()
        outside=self.root/'outside';outside.write_text('public source')
        (source/'alias.cpp').symlink_to(outside)
        data['files']['alias.cpp']['target']=str(outside);manifest.write_text(json.dumps(data))
        with self.assertRaises(runner.AcceptanceError):runner.source_manifest(source,manifest)

    def test_missing_native_binary_is_failure(self):
        with self.assertRaises(runner.AcceptanceError):runner.binary(self.root,'btx-cryptocore-tool','Release')


if __name__=='__main__':unittest.main()
