import contextlib
import io
import json
import sys
import tempfile
import types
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


class SafeTensorsOnlyTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def model(self, name, weights=("model.safetensors",)):
        directory = self.root / name
        directory.mkdir()
        (directory / "config.json").touch()
        for weight in weights:
            (directory / weight).touch()
        return directory

    def index(self, directory, *shards, name="model.safetensors.index.json"):
        weight_map = {f"layers.{i}.weight": shard for i, shard in enumerate(shards)}
        (directory / name).write_text(json.dumps({"weight_map": weight_map}), encoding="utf-8")

    def generate(self, directory):
        """Run the SafeTensors path against stub torch and transformers modules."""
        calls = []

        def loader(kind):
            def from_pretrained(path, **kwargs):
                calls.append((kind, path, kwargs))
                if kind == "model":
                    raise RuntimeError("stub model")
                return types.SimpleNamespace()
            return types.SimpleNamespace(from_pretrained=from_pretrained)

        torch = types.ModuleType("torch")
        torch.cuda = types.SimpleNamespace(is_available=lambda: False)
        torch.bfloat16 = "bfloat16"
        torch.float32 = "float32"
        transformers = types.ModuleType("transformers")
        transformers.AutoTokenizer = loader("tokenizer")
        transformers.AutoModelForCausalLM = loader("model")
        output = io.StringIO()
        with (
            patch.dict(sys.modules, {"torch": torch, "transformers": transformers}),
            contextlib.redirect_stdout(output),
            self.assertRaises(SystemExit),
        ):
            generate_local.generate_safetensors(directory, "example", 4)
        return calls, json.loads(output.getvalue())["error"]

    def assert_refused(self, directory, detail):
        calls, error = self.generate(directory)
        self.assertEqual(calls, [])
        self.assertTrue(error.startswith("unsafe_format: "), error)
        self.assertIn(detail, error)

    def test_model_is_loaded_from_safetensors_only(self):
        directory = self.model("model")
        calls, _ = self.generate(directory)
        self.assertEqual([(kind, path) for kind, path, _ in calls],
                         [("tokenizer", str(directory)), ("model", str(directory))])
        options = calls[1][2]
        self.assertIs(options.get("use_safetensors"), True)
        self.assertIs(options.get("local_files_only"), True)
        self.assertIs(options.get("trust_remote_code"), False)

    def test_other_weight_formats_are_refused_before_loading(self):
        names = ("pytorch_model.bin", "PYTORCH_MODEL.BIN", "model.ckpt", "model.ckpt.index",
                 "tf_model.h5", "flax_model.msgpack", "model.pickle", "weights.pt", "weights.pth",
                 "vocab.pkl", "nested/optimizer.pt")
        for i, name in enumerate(names):
            with self.subTest(name=name):
                directory = self.model(f"model-{i}")
                (directory / name).parent.mkdir(exist_ok=True)
                (directory / name).touch()
                self.assert_refused(directory, name)

    def test_peft_adapter_config_is_refused_before_loading(self):
        directory = self.model("model")
        adapter_config = directory / "adapter_config.json"
        adapter_config.write_text('{"base_model_name_or_path": "base"}', encoding="utf-8")
        self.assert_refused(directory, "adapter_config.json")

    def test_index_must_name_safetensors_files_in_the_model_directory(self):
        outside = self.root / "outside.safetensors"
        outside.touch()
        shards = ("model-00002-of-00002.data", "../outside.safetensors", "nested/model.safetensors",
                  "missing.safetensors", str(outside))
        for i, shard in enumerate(shards):
            with self.subTest(shard=shard):
                directory = self.model(f"model-{i}", ("model-00001-of-00002.safetensors",
                                                      "model-00002-of-00002.data"))
                (directory / "nested").mkdir()
                (directory / "nested" / "model.safetensors").touch()
                self.index(directory, "model-00001-of-00002.safetensors", shard)
                # The error quotes a shortened repr of the name, so match an absolute
                # path by the fixed text.
                detail = "not a SafeTensors file" if Path(shard).is_absolute() else shard
                self.assert_refused(directory, detail)

    def test_unreadable_index_is_refused(self):
        bodies = ("{", "[]", '{"weight_map": []}', '{"weight_map": {"a": ["x.safetensors"]}}',
                  '{"weight_map": {"a": 5}}')
        for i, body in enumerate(bodies):
            with self.subTest(body=body):
                directory = self.model(f"model-{i}")
                (directory / "model.safetensors.index.json").write_text(body, encoding="utf-8")
                self.assert_refused(directory, "model.safetensors.index.json")

    def test_sharded_safetensors_with_a_leftover_bin_index_still_loads(self):
        shards = ("model-00001-of-00002.safetensors", "model-00002-of-00002.safetensors")
        directory = self.model("model", shards)
        self.index(directory, *shards)
        self.index(directory, "pytorch_model-00001-of-00002.bin", "pytorch_model-00002-of-00002.bin",
                   name="pytorch_model.bin.index.json")
        calls, _ = self.generate(directory)
        self.assertEqual([kind for kind, _, _ in calls], ["tokenizer", "model"])


if __name__ == "__main__":
    unittest.main()
