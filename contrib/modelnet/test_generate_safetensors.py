import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import generate_local


class SafeTensorsCheckoutTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def model(self, directory):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "config.json").touch()
        (directory / "model.safetensors").touch()

    def selected_directory(self):
        with (
            patch("sys.argv", ["generate_local.py", "--dir", str(self.root)]),
            patch("sys.stdin", io.StringIO('{"prompt":"example","max_new_tokens":4}\n')),
            patch.object(generate_local, "generate_safetensors") as load_model,
        ):
            generate_local.main()
        load_model.assert_called_once()
        self.assertEqual(load_model.call_args.args[1:], ("example", 4))
        return load_model.call_args.args[0]

    def test_picks_the_only_nested_model_directory(self):
        model = self.root / "models" / "complete"
        self.model(model)
        self.assertEqual(self.selected_directory(), model)

    def test_keeps_an_existing_checkout_root(self):
        self.model(self.root)
        self.model(self.root / "other")
        self.assertEqual(self.selected_directory(), self.root)

    def test_does_not_pick_one_of_two_nested_models(self):
        self.model(self.root / "first")
        self.model(self.root / "second")
        self.assertEqual(self.selected_directory(), self.root)

    def test_does_not_ignore_weights_outside_the_nested_directory(self):
        self.model(self.root / "model")
        (self.root / "additional.safetensors").touch()
        self.assertEqual(self.selected_directory(), self.root)

    def test_no_safetensors_returns_an_error_without_loading(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
            self.selected_directory()
        self.assertIn("no GGUF or SafeTensors weights", output.getvalue())


if __name__ == "__main__":
    unittest.main()
