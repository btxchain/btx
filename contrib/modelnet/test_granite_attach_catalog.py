"""Verify the reported catalog final state belongs to the completed retrieval."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import granite_attach_poll as poll


class CatalogAttributionTest(unittest.TestCase):
    def check(self, models, model_id="wanted"):
        job = {"status": "done", "job_id": "job", "model_id": model_id}
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            sock = Path(directory) / "socket"
            sock.touch()
            with patch("sys.argv", ["poll", "--sock", str(sock), "--job-id", "job", "--expect-bytes", "3"]), \
                 patch.object(poll, "rpc", side_effect=[{"jobs": [job]}, {"models": models}]), \
                 redirect_stdout(output):
                self.assertEqual(0, poll.main())
        verdict = output.getvalue().split("GRANITE_ATTACH PASS ", 1)
        self.assertEqual(2, len(verdict))
        self.assertEqual(model_id, json.loads(verdict[1]).get("model_id"))

    def test_catalog_order(self):
        wanted = dict(model_id="wanted", bytes=3, seeded=True, content_admission="BYTES_VERIFIED")
        other = dict(model_id="older", bytes=1, seeded=False)
        for models in ([wanted, other], [other, wanted]):
            with self.subTest(models=models):
                self.check(models)

    def test_unrelated_model_cannot_prove_retrieval(self):
        other = dict(model_id="older", bytes=3, seeded=True, bytes_verified=True)
        for models, target in (([other], "wanted"), ([other], "")):
            with self.subTest(target=target), self.assertRaises(SystemExit):
                self.check(models, target)

    def test_target_must_meet_every_original_condition(self):
        other = dict(model_id="older", bytes=3, seeded=True, bytes_verified=True)
        for values in (dict(bytes=2), dict(seeded=False), dict(bytes_verified=False)):
            wanted = dict(other, model_id="wanted")
            wanted.update(values)
            with self.subTest(values=values), self.assertRaises(SystemExit):
                self.check([other, wanted])
        self.check([dict(other, model_id="wanted")])


if __name__ == "__main__":
    unittest.main()
