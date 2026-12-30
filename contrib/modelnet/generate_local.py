#!/usr/bin/env python3
"""Local generate adapter for btx-modeld (BTX_MODEL_GENERATE).

Reads one JSON object from stdin:
  {"prompt":"...","max_new_tokens":32}

Writes one JSON line to stdout. Never downloads, never trust_remote_code,
never a network server, never spends.

SafeTensors: transformers + local_files_only + use_safetensors; other weight
formats and pickle fail closed. GGUF: BTX_LLAMA_CLI.
Missing deps → ok=false NOT_RUN (not a fake generate).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def fail(msg: str, code: int = 2) -> None:
    print(json.dumps({"ok": False, "error": msg, "generated": False}), flush=True)
    raise SystemExit(code)


def read_request(max_new_default: int) -> tuple[str, int]:
    raw = sys.stdin.readline()
    prompt = ""
    max_new = max_new_default
    if raw.strip():
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as e:
            fail(f"stdin json: {e}")
        if not isinstance(req, dict):
            fail("stdin must be a JSON object")
        if "prompt" in req and req["prompt"] is not None:
            prompt = str(req["prompt"])
        if "max_new_tokens" in req and req["max_new_tokens"] is not None:
            max_new = int(req["max_new_tokens"])
    max_new = max(1, min(max_new, 512))
    if len(prompt) > 64 * 1024:
        fail("prompt too large")
    return prompt, max_new


def find_gguf(root: Path) -> Path | None:
    path = next(root.rglob("*.gguf"), None)
    if path is None:
        return None
    split = re.fullmatch(r"(.+)-[0-9]{5}-of-([0-9]{5})\.gguf", path.name)
    if split is None:
        return path

    # llama.cpp opens a split model from its first shard, regardless of the
    # order in which the files were written or discovered.
    stem, count = split.groups()
    first = path.with_name(f"{stem}-00001-of-{count}.gguf")
    if not first.is_file():
        fail(f"missing first GGUF shard: {first.name}")
    return first


def find_safetensors(root: Path) -> Path | None:
    weights = list(root.rglob("*.safetensors"))
    if not weights:
        return None
    if (root / "config.json").is_file():
        return root

    # Checkout paths are preserved. Load a nested model only when its sole
    # config and all weights identify one directory.
    configs = [path for path in root.rglob("config.json") if path.is_file()]
    if len(configs) == 1:
        model_dir = configs[0].parent
        if all(path.is_relative_to(model_dir) for path in weights):
            return model_dir
    return root


# Pickle containers and the other weight formats transformers can load.
NON_SAFETENSORS_SUFFIXES = (".bin", ".ckpt", ".h5", ".msgpack", ".pickle", ".pkl", ".pt", ".pth")


def require_safetensors_only(model_dir: Path) -> None:
    for path in sorted(model_dir.rglob("*")):
        name = path.name.lower()
        if (name.endswith(NON_SAFETENSORS_SUFFIXES) or ".ckpt." in name) and path.is_file():
            fail(f"unsafe_format: {path.relative_to(model_dir).as_posix()} is not SafeTensors")

    # With peft installed, transformers would load the base model this file
    # names, from a directory these checks do not cover.
    if (model_dir / "adapter_config.json").exists():
        fail("unsafe_format: adapter_config.json (a PEFT adapter) is not supported")

    # transformers loads every shard the index names, and reads a shard as
    # SafeTensors only when its name ends in .safetensors.
    index = model_dir / "model.safetensors.index.json"
    if not index.is_file():
        return
    try:
        shards = set(json.loads(index.read_text(encoding="utf-8"))["weight_map"].values())
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        fail(f"unsafe_format: {index.name}: {type(e).__name__}")
    for shard in sorted(shards, key=str):
        if (
            not isinstance(shard, str)
            or not shard.endswith(".safetensors")
            or Path(shard).name != shard
            or not (model_dir / shard).is_file()
        ):
            fail(f"unsafe_format: {index.name} names {str(shard)[:200]!r}, not a SafeTensors file in the model directory")


def generate_gguf(gguf: Path, prompt: str, max_new: int) -> None:
    cli = os.environ.get("BTX_LLAMA_CLI", "")
    if not cli or not os.path.isfile(cli) or not os.access(cli, os.X_OK):
        fail("GGUF checkout but BTX_LLAMA_CLI is not an executable; NOT_RUN")
    # Run the same configured file we checked, without a second lookup on PATH.
    executable = Path(cli).absolute()
    # Current llama.cpp distributions separate the interactive CLI from the
    # completion program. Keep accepting standalone or custom CLI backends.
    if executable.name in ("llama-cli", "llama-cli.exe"):
        completion = executable.with_name("llama-completion" + executable.suffix)
        if completion.is_file() and os.access(completion, os.X_OK):
            executable = completion
    cmd = [
        str(executable),
        "-m",
        str(gguf),
        "-p",
        prompt,
        "-n",
        str(max_new),
        "-ngl",
        os.environ.get("BTX_LLAMA_NGL", "99"),
        "--no-display-prompt",
    ]
    if executable.name in ("llama-completion", "llama-completion.exe"):
        cmd.append("--no-conversation")
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            check=False,
            capture_output=True,
            text=True,
            timeout=int(os.environ.get("BTX_GENERATE_TIMEOUT_S", "600")),
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        fail(f"llama-cli: {e}")
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "llama-cli failed").strip().split("\n")[-1]
        fail(err[:500])
    text = (proc.stdout or "").strip()
    print(
        json.dumps(
            {
                "ok": True,
                "generated": True,
                "text": text,
                "backend": "llama.cpp",
                "format": "gguf",
                "remote_inference": False,
            }
        ),
        flush=True,
    )


def generate_safetensors(root: Path, prompt: str, max_new: int) -> None:
    require_safetensors_only(root)
    try:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer
    except ImportError as e:
        fail(f"transformers/torch not installed ({e}); set BTX_MODEL_GENERATE after installing; NOT_RUN")
    device = "cuda" if torch.cuda.is_available() else "cpu"
    try:
        tok = AutoTokenizer.from_pretrained(
            str(root), local_files_only=True, trust_remote_code=False
        )
        model = AutoModelForCausalLM.from_pretrained(
            str(root),
            local_files_only=True,
            trust_remote_code=False,
            use_safetensors=True,
            torch_dtype=torch.bfloat16 if device == "cuda" else torch.float32,
            device_map="auto" if device == "cuda" else None,
        )
        if device == "cpu":
            model = model.to(device)
        if tok.pad_token_id is None:
            tok.pad_token = tok.eos_token
        inputs = tok(prompt, return_tensors="pt")
        inputs = {k: v.to(model.device) for k, v in inputs.items()}
        with torch.no_grad():
            out = model.generate(
                **inputs,
                max_new_tokens=max_new,
                do_sample=False,
                pad_token_id=tok.pad_token_id,
            )
        text = tok.decode(out[0, inputs["input_ids"].shape[-1] :], skip_special_tokens=True)
    except Exception as e:  # noqa: BLE001 — adapter fail-closes to JSON
        fail(f"transformers generate: {type(e).__name__}: {e}")
    print(
        json.dumps(
            {
                "ok": True,
                "generated": True,
                "text": text,
                "backend": "transformers",
                "format": "safetensors",
                "device": device,
                "remote_inference": False,
            }
        ),
        flush=True,
    )


def main() -> None:
    ap = argparse.ArgumentParser(description="BTX local generate adapter")
    ap.add_argument("--dir", required=True, help="materialized checkout")
    ap.add_argument("--max-new-tokens", type=int, default=32)
    args = ap.parse_args()
    root = Path(args.dir)
    if not root.exists():
        fail("checkout missing")
    prompt, max_new = read_request(args.max_new_tokens)
    if not prompt:
        fail("empty prompt")
    gguf = find_gguf(root)
    if gguf is not None:
        generate_gguf(gguf, prompt, max_new)
        return
    safetensors = find_safetensors(root)
    if safetensors is not None:
        generate_safetensors(safetensors, prompt, max_new)
        return
    fail("no GGUF or SafeTensors weights in checkout")


if __name__ == "__main__":
    main()
