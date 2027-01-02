# Native Engine Optimizer (`v3opt_proto.dll` + `v3_mem_launcher.exe`) & AVX2/CUDA SDK

Zero-disk-patch, zero-gameplay-change native C++20/AVX2 engine optimization and profiling source for **Victoria 3 `release/1.15.3`** (`victoria3.exe`, Windows x86-64, PE `TimeDateStamp = 1796031117`).

When paired with the verified 13-file script recipe in [`../scripts_recipe/`](../scripts_recipe/), the verified annual configuration (`mask = 4779519`, 60 ms main-lock pacing, 0 UI frames skipped, normal audio, 12 monthly saves) achieved:

- **1.8901×** across four paired 12-month observer runs (`95.878 s -> 50.727 s`, 48/48 monthly windows faster)
- **2.0272×** in same-session 12-month repeats (`119.759 s -> 59.077 s`)
- **100% byte-exact decompressed gamestate parity** (`974,352,397 B`) across all 12 monthly saves against vanilla (`d300`)

See [`../docs/v18a1_annual_report.md`](../docs/v18a1_annual_report.md) and [`../data/benchmarks_v18a1.csv`](../data/benchmarks_v18a1.csv) for complete verification tables.

## Targets

| Target | Source | Role |
|---|---|---|
| `v3opt_proto.dll` | `src/v3opt_proto.cpp`, `include/phase_clock/task_hours.hpp` | In-memory engine optimizer & profiler for `victoria3.exe` v1.15.3 (fails safe to no-op on any other version or when `V3OPT_PROTO_FAST_HOOKS=0`). |
| `v3_mem_launcher.exe` | `src/v3_mem_launcher.cpp` | Memory-guarded isolated launcher (`CREATE_SUSPENDED`, Windows Job Object memory ceiling, `CreateRemoteThread(LoadLibraryW)`). Never writes to the game installation directory. |
| `version.dll` | `src/version_proxy.cpp`, `src/version.def`, `v3opt_core` | Clean Win64 `System32\version.dll` pass-through proxy + offline/research shader-hook & RTTI scanner SDK. |
| `v3opt_selftest.exe` | `tests/v3opt_selftest.cpp` | Offline self-test suite verifying proxy forwarding/unload safety, HLSL compilation, PE RTTI discovery (272 TickTasks), Robin Hood / `CFixedPoint` / `TaskHours` math parity, and AVX2 Roofline benchmarks. |
| `v3opt_proto_dummy_host.exe` | `tests/v3opt_proto_dummy_host.cpp` | Minimal dummy host for exercising `v3_mem_launcher.exe` without launching the game. |
| `cuda/v3opt_cuda_bench.cu` | `cuda/v3opt_cuda_bench.cu`, `shaders/v3_pop_needs.hlsl` | Standalone CUDA 13.1 (`sm_120`) + HLSL `cs_5_0` Roofline micro-benchmarks (outside the game process). |

## Verified Configuration & Safe Defaults

- **Default (`V3OPT_PROTO_FAST_HOOKS=0`, `profile_dag=0`, `profile_cmds=0`)**: installs **zero** inline patches.
- **PE version guard**: verifies `TimeDateStamp == 1796031117` (`release/1.15.3`) before installing any game hook; refuses to patch any other build.
- **Verified annual bitmask (`4779519` = `0x0048EDFF`)**:
  - Core compute & lock-contention optimizations (`60671`: Robin Hood modifier scale/insert fast paths, WakeWorkers fallthrough fix, branchless reciprocal period checks, single-pass scans, etc.)
  - `Bit 19` (`524288`): parallel/fast hot-loop compute path
  - `Bit 22` (`4194304`): fast Pop change record path
  - `Bit 8` (`256`): lossless `DEFLATE` level 1 for monthly autosave ZIP creation (+21.93% compressed `.v3` size, 0-byte decompressed gamestate diff)
  - Paired with `V3OPT_PROTO_MAIN_LOCK_PACE_MS=60` and `V3OPT_PROTO_MAIN_LOCK_SKIP_MS=0` (zero UI frames skipped)
- **Experimental (`Bit 23` = `8388608`, `V3OptProtoVersion() == 19`)**: off by default and NOT included in the verified `4779519` mask. Keep `4779519` for verified runs.

## Build Instructions (Windows x64, MSVC 2022 + CMake 3.22+)

```powershell
cmake -S native -B native/build -G "Visual Studio 17 2022" -A x64
cmake --build native/build --config Release
```

All C++ targets compile cleanly under `/W4 /WX` (zero warnings, zero errors) with MSVC 19.44+ and Windows 11 SDK. Once built into `native/build/Release/`, running `install.bat` in the repository root automatically picks up your locally built `v3opt_proto.dll` and `v3_mem_launcher.exe` instead of downloading them from GitHub Releases.

### Player Mode (`v3_mem_launcher.exe --play-mode`)

`v3_mem_launcher.exe` supports two modes:
- **Player mode (`--play-mode`, used by `install.bat` desktop shortcut)**: launches `victoria3.exe` suspended with `--work-dir <Victoria 3>/binaries`, injects `v3opt_proto.dll` in memory, verifies the module loaded, resumes `victoria3.exe`, and exits immediately with code `0` (no benchmark JobObject memory kill or 300-second timeout).
- **Benchmark mode (default, without `--play-mode`)**: attaches a Windows Job Object memory limit (`--mem-limit-mb 14500`), monitors free RAM/Commit, and enforces `--timeout-s`.

### Run Offline Self-Tests

```powershell
.\native\build\Release\v3opt_selftest.exe `
  .\native\build\Release\version.dll `
  .\native\shaders\v3_pop_needs.hlsl `
  "D:\SteamLibrary\steamapps\common\Victoria 3\binaries\victoria3.exe" `
  .\native\build\selftest_cpu_results.json
```

(If Victoria 3 is installed elsewhere, pass your path to `victoria3.exe` as argument 3; if omitted or absent, Test 3 skips cleanly and all other offline tests still run.)

### Optional: Build Standalone CUDA Benchmark (CUDA 13.1+)

```powershell
nvcc -O3 -std=c++20 -arch=sm_120 -Xcompiler "/W3 /utf-8" native/cuda/v3opt_cuda_bench.cu -o native/build/Release/v3opt_cuda_bench.exe
```

## Safety & Invariants

- Never patches `victoria3.exe` on disk and never writes logs inside the game installation directory or `C:\Windows`.
- Zero gameplay or rule changes; designed strictly for 1.15.3 on Windows x64.
- Prebuilt binaries are intentionally excluded from Git; build directly from source above.
