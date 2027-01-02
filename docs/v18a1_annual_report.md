# Verified Annual Benchmark Report — Native Engine Optimizer (`4779519`) + 13-File Script Recipe (`d84`)

**Pooled 4-pair annual speedup: 1.8901×** (`95.878 s -> 50.727 s`, 48/48 monthly windows faster).  
**Same-session repeat (`d316–321`): 2.0272×** (`119.759 s -> 59.077 s`).  
All runs kept **normal audio**, **12 monthly autosaves**, **zero UI frames skipped**, and achieved **100% byte-exact decompressed gamestate parity** across all 12 monthly saves against vanilla.

Raw pair rows are recorded in [`../data/benchmarks_v18a1.csv`](../data/benchmarks_v18a1.csv).

## Test Protocol

- **Game version**: Victoria 3 `release/1.15.3` (`95a042d0b25`, Windows x64, 1280×720 DX11 windowed).
- **Hardware**: Intel Core i7-13620H (6P/12T + 4E = 16 logical cores) + NVIDIA RTX 5070 Laptop GPU, 23.72 GB RAM.
- **Measurement window**: 1836-04-03 to 1837-04-03 (1,460 matched tick-start to tick-start intervals from isolated single-player observer copies of save `d06`).
- **Control (Vanilla)**: no mods, no DLL, normal audio, 12 monthly saves.
- **Optimized (`4779519`)**:
  - Native in-memory engine optimizer (`native/src/v3opt_proto.cpp`, verified `v18a1` mask `4779519`, 60 ms main-lock pacing, 0 UI skip, lossless DEFLATE level 1 for monthly saves)
  - Verified 13-file two-mod script pair reconstructed via [`../scripts_recipe/rebuild.py`](../scripts_recipe/rebuild.py) (`v3_support_order` + `v3_progress_index`)
  - Profiling/sampling hooks completely disabled during timed runs.

## Pooled 4-Pair Annual Results (`v18a1_four`)

| Vanilla & Optimized Pair | Vanilla (s) | Optimized (s) | Overall Speedup | Midnight Speedup | Faster Days | Faster Months |
|---|---:|---:|---:|---:|---:|---:|
| `r249` / `t251` | 95.521 | 50.845 | 1.879× | 1.831× | 365 / 365 | 12 / 12 |
| `r254` / `t252` | 95.057 | 51.170 | 1.858× | 1.814× | 365 / 365 | 12 / 12 |
| `r265` / `i266` | 96.481 | 49.996 | 1.930× | 1.880× | 364 / 365 | 12 / 12 |
| `r270` / `i269` | 96.452 | 50.899 | 1.895× | 1.853× | 365 / 365 | 12 / 12 |
| **4-Pair Mean** | **95.878** | **50.727** | **1.8901×** | **1.8445×** | **1459 / 1460** | **48 / 48** |

### Time-of-Day Breakdown (`v18a1_four` Mean)

| Bucket | Vanilla (s) | Optimized (s) | Speedup |
|---|---:|---:|---:|
| Regular midnight | 37.186 | 18.051 | 2.060× |
| Weekly midnight | 19.807 | 10.738 | 1.845× |
| Month-start midnight (incl. autosave) | 10.626 | 7.871 | 1.350× |
| **All midnight** | **67.620** | **36.660** | **1.845×** |
| **Daytime (06 / 12 / 18h)** | **28.258** | **14.068** | **2.009×** |
| **Full Year** | **95.878** | **50.727** | **1.890×** |

## Same-Session Repeat (`d316–321`)

In a later session under higher background host CPU activity (~2.5–2.9 non-game logical cores), the exact same `4779519` + 13-file `d84` configuration was re-timed in forward/reverse order against vanilla:

| Configuration | Forward (s) | Reverse (s) | Mean (s) | Speedup |
|---|---:|---:|---:|---:|
| Vanilla (`r316`, `r321`) | 119.763 | 119.755 | 119.759 | 1.0000× |
| Optimized (`i317`, `i320`) | 58.900 | 59.253 | 59.077 | **2.0272×** |

Because absolute wall-clock times shifted between sessions, always compare within the same session rather than subtracting ratios across sessions.

## Save-File & Gameplay Parity

- **Decompressed gamestate**: across 12 monthly saves (`d247`/`d248` vs vanilla `d188`/`d300`), all **974,352,397 bytes** of uncompressed `gamestate` matched vanilla byte-for-byte (only run ID, host timestamp, and declared mod names differ).
- **Workload & logs**: every annual run executed **55,155,136** AI budget evaluations with identical ordered effects (17) and identical vanilla log/error lines (16).
- **Autosave size tradeoff**: lossless `DEFLATE` level 1 (`Bit 8`) keeps standard single-member `.v3` ZIP format while increasing total compressed size across 12 monthly saves by **+21.93%** (`136.6 MB -> 166.6 MB`, or ~12.9 MB across the 5 rolling autosaves).

## Scope Limits & Honest Disclosure

- Measurements cover the 1836–1837 observer year on one Windows host (`1.15.3`). Late-game campaigns, player interaction, multiplayer, ironman, and other game versions have not been verified.
- The current source tree in [`../native/`](../native/) is `V3OptProtoVersion() == 19` (`v19a`), which preserves the verified `4779519` control path bit-identically and keeps experimental `Bit 23` (`8388608`) off by default.
