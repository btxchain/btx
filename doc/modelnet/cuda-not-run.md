# CUDA / runtime GPU qualification

This source is **0.34.19**. v0.34.19 is the shipped release. `v0.34.18` is the previous shipped release. Consensus is unchanged. `automatic_spend_atoms` stays `"0"`.

GPU runtime qualification is **not** a proof of model usefulness or safety.
`capabilities.cuda_qualification=true` means an **isolated worker** exists
(`QualifyFile` never `cudaSetDevice`). No `btxd` or `btx-modeld` option turns
runtime qualification on, so the result is `NOT_RUN_CUDA_ISOLATION`. A live
`GPU-01 RUNTIME_OBSERVED` is
`contrib/modelnet/cuda-isolated-e2e.sh`. The packaged bar is
`planning/acceptance-matrix.csv`.

## Policy

- Static qualification (`btx-modelcheck` / `QualifyFile`) never launches
  CUDA kernels. It reads SafeTensors/GGUF **headers** vs filesystem size.
- Pickle / `.pt` / Python / `.so` are rejected before any runtime.
- Runtime qualification is library and test code in this tree: no `btxd` or
  `btx-modeld` option enables it (both refuse `-modelruntimecheck`). The result
  is `NOT_RUN_CUDA_ISOLATION`, and libcuda is not loaded.
- When the library is asked for it, `QualifyRuntime` posix_spawns
  `BTX_CUDA_QUAL_WORKER` or PATH `cuda_qual_worker` with `--gpu=N` and
  optional `--allow-shared-gpu` from `BTX_ALLOW_SHARED_GPU`. `btxd` never
  `cudaSetDevice` for model qualification.
- Process proof: `CUDA_HOST=<cuda-workstation> contrib/modelnet/cuda-isolated-e2e.sh`.
  Do not set `BTX_LIVE_ATTESTOR=1`. Never SIGKILL production `btxd.real`.
- Shared validation GPUs remain B0-restricted: model qualification must
  not starve ExactReplay. The ISO-05 FIT reserve is 4096 MiB. A lower
  `--reserve-mib` / `CUDA_FIT_RESERVE_MIB` is a labelled operator override
  (`OVERRIDE_PASS`, see [howto.md](howto.md) §10), not release qualification.

Do not treat a `STRUCTURE_VERIFIED` shard as “it runs on this GPU.”

`loadmodel` with `BTX_MODEL_CUDA_LOADER --hold --smoke` is a **separate**
operator path: it may keep SafeTensors resident and xor-smoke them. That is
**not** `generatemodel`. CUDA smoke is not generate. Host-profile generate:
[generate.md](generate.md).

Current evidence: the RTX workstation CUDA qualification worker compiles
successfully with `nvcc -c`, and the production validator remains the only
GPU process. Runtime kernel execution is intentionally still `NOT_RUN` until
a separate GPU or explicit operator authorization permits sharing the live
device.
