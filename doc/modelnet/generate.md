# Local generate (host-profile match)

**Status:** this tree is **0.34.19**. The shipped release is **v0.34.19**.
`v0.34.18` is the previous shipped release. Published archives are
**v0.34.19**. This page is the operator contract for
**local one-shot generate** after a replica is complete. It is **not** a
remote inference marketplace, not a network server, and not CUDA
`--hold --smoke`. On helper start, a `catalog.json` or `watches.json` field
of the wrong type is kept. The helper starts, and a later save of that
damaged file is refused. Whole-file retrieve progress counts streamed bytes,
so `getmodeljob` does not stay at 0 percent. A restored retrieve job reports
`running` once its worker starts. The whole-file shortcut stays until one
piece has arrived.

People: [end-to-end.md](end-to-end.md), [first-run.md](first-run.md) §6.
Agents: [agent-recipes.md](agent-recipes.md).
RPC catalogue: [rpc.md](rpc.md). Adapter: [../../contrib/modelnet/generate_local.py](../../contrib/modelnet/generate_local.py).

`automatic_spend_atoms` stays **0**. `execution_profile` stays **0**
(unqualified identity, not a PASS). `trust_remote_code` stays **false**.

## What “compatible with this host” means

`getmodelhostprofile` reports what **this helper process** can generate.
`generatemodel` then fail-closes unless the checkout matches that profile.

| Artifact | This host must have | Adapter |
|---|---|---|
| **GGUF** | `BTX_LLAMA_CLI` executable, **or** `BTX_MODEL_GENERATE` | llama.cpp, or `generate_local.py` wrapping it |
| **Allowlisted SafeTensors** | `BTX_MODEL_GENERATE` pointing at a stdin-JSON adapter | typically `generate_local.py` (`transformers`, `local_files_only=True`, `use_safetensors=True`) |
| **EXL3** | `BTX_EXL3_CLI` executable | same stdin JSON contract as `BTX_MODEL_GENERATE` (`--dir`, `--max-new-tokens`). Not llama.cpp and not the SafeTensors adapter. |

Allowlisted `config.json` `architectures[]` include Llama, Mistral, Mixtral,
Qwen2/Qwen3, Gemma, Phi, GPT-2 / GPT-Neo, Bloom, Granite / GraniteMoe /
**GraniteMoeHybrid**, Mamba, and a short related set. `custom_auto_map` and
unknown class names fail closed (`unknown_architecture`).

Pickle / `.pt` / `.pkl` / `.so` fail closed (`unsafe_format`). A `.exl3`
name is not accepted unless the bytes are a SafeTensors container; pickle
magic and a GGUF payload under that name fail closed. Missing weights fail
closed (`no_weights`). SafeTensors without an adapter fails closed
(`no_generate_adapter`). GGUF without llama.cpp or a generate adapter fails
closed (`no_gguf_backend`). EXL3 without `BTX_EXL3_CLI` fails closed
(`no_exl3_backend`). `auto_map` without a known architecture fails closed
(`custom_code`). A `quant_method: exl3` declaration is not handed to the
generic SafeTensors loader. Search label `weight_format=exl3` is not part
of the model-core hash (`format_profile` stays 1, the SafeTensors container).

`generate_local.py` also fails closed (`unsafe_format`) on a `.bin`,
`.ckpt`, `.h5` or `.msgpack` file in the model directory, on a PEFT
`adapter_config.json`, and on a `model.safetensors.index.json` entry that
is not a `.safetensors` file in that directory.

CUDA xor-smoke (`BTX_MODEL_CUDA_LOADER --hold --smoke`) is **not** generate.
`getmodelhostprofile` sets `cuda_smoke_is_not_generate=true`. `generatemodel`
SIGTERMs a helper-spawned CUDA loader child for that replica before the
adapter runs (never production `btxd`).

## Operator env

| Env | Role |
|---|---|
| `BTX_MODEL_GENERATE` | Executable adapter. Helper writes one JSON line on stdin (`prompt`, `max_new_tokens`) and expects one JSON line on stdout (`ok`, `text`, `backend`). |
| `BTX_LLAMA_CLI` | GGUF path when no generate adapter is set. Helper runs `-m` `-p` `-n` `--no-display-prompt`. |
| `BTX_EXL3_CLI` | EXL3 only. Helper `exec`s the executable with `--dir <checkout> --max-new-tokens N` and writes the prompt JSON on stdin. No shell and no `trust_remote_code`. |
| `BTX_MODEL_CUDA_LOADER` | Optional resident smoke on `loadmodel`. Not used as a generate backend. |
| `BTX_LLAMA_NGL` | Optional offload layers for `generate_local.py` GGUF path (default `99`). |
| `BTX_GENERATE_TIMEOUT_S` | Optional timeout in seconds (default `600`). For SafeTensors, set a positive integer in the helper's environment. The helper caps it at 600 seconds. For GGUF, `generate_local.py` uses the setting for its llama.cpp subprocess. |

Do not pip into `/tmp` (tmpfs). Do not enable `trust_remote_code`. Missing
torch/transformers/llama-cli must return `ok=false` / `NOT_RUN`, not a fake
completion.

## People path

Replica must be **complete** (`getmodel` `FREE_ONLY` first if it is a share).

```bash
export BTX_MODEL_GENERATE="$PWD/contrib/modelnet/generate_local.py"
# GGUF also:
# export BTX_LLAMA_CLI=/path/to/llama-cli
# EXL3 only (not llama.cpp):
# export BTX_EXL3_CLI=/path/to/exl3-generate

contrib/modelnet/btx-model host-profile
contrib/modelnet/btx-model path NAME          # checkout / usable_runtime_root
contrib/modelnet/btx-model generate NAME "Hello" --max-new-tokens 32
```

Unix RPC (one JSON line). `generatemodel` shares the **24h** helper wait with
`importmodel` / `getmodel` / `loadmodel`.

```json
{"jsonrpc":"1.0","id":1,"method":"getmodelhostprofile","params":[]}
{"jsonrpc":"1.0","id":1,"method":"generatemodel","params":["<id-or-btx://>",{"prompt":"Hello","max_new_tokens":32}]}
```

Success flags: `generated=true`, `local_generate=true`, `compatible=true`,
`inference=false`, `remote_inference=false`, `network_server=false`.
Incompatible unix replies use `error.code=INCOMPATIBLE_HOST_PROFILE` and
`error.message` is the reason (`unknown_architecture`, `no_generate_adapter`,
`no_exl3_backend`, `custom_code`, `unsafe_format`, …).

Prompt max **64 KiB**. `max_new_tokens` is clamped **1..512** (default 32).

## Load vs generate

| RPC | Does | Does not |
|---|---|---|
| `exportmodelpath` | Materialize checkout; hardlink from `source_path` when SHA-384 still matches | Start a runtime |
| `loadmodel` | Inventory SafeTensors; optional CUDA `--hold --smoke` when `BTX_MODEL_CUDA_LOADER` is set | Start a network inference server |
| `unloadmodel` | SIGTERM the helper-spawned CUDA loader child | Touch production `btxd` |
| `generatemodel` | One-shot local tokens for a host-compatible replica | Listen on a TCP inference port |

Granite-4.0-h-tiny is SafeTensors **hybrid MoE/Mamba**
(`GraniteMoeHybridForCausalLM`). It is on the generate allowlist. llama.cpp
cannot open that checkout without GGUF conversion. CUDA smoke on those
tensors is still not generate. Real tokens need `transformers` that can load
the architecture with `trust_remote_code=False`. Missing deps stay `NOT_RUN`.

## Honesty

- `STRUCTURE_VERIFIED` is not usefulness, safety, or alignment.
- A fake unit-test adapter proves the RPC path. It is not a model quality claim.
- Live Hugging Face / R2 WAN is still operator-gated (`live_wan`).
- This page is not CSV PASS.
