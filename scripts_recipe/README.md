# Verified 13-File Script Recipe (`d84`) / 十三文件零内容差异脚本配方

[English](#english) · [简体中文](#简体中文)

---

## English

This directory reconstructs the exact **13-file, zero-gameplay-diff script mod pair** (`v3_support_order` + `v3_progress_index`) used in our verified **1.89×–2.03×** 12-month annual benchmarks — locally from your own installed **Victoria 3 `1.15.3` (`95a042d0b25`)** files.

- **No Paradox game files are redistributed** in this folder. `changes.json` and `progress.json` store only line-indexed transforms plus strict SHA-256 input/output digests.
- **Zero external dependencies**: requires only Python 3.10+ (tested on Python 3.12 standard library on Windows).
- **Safe by construction**: never launches the game, never writes into the game installation directory or user playset, and aborts immediately if any input file SHA-256 does not match Victoria 3 `1.15.3`.

### Usage

1. Check compatibility and reconstruct in memory (writes nothing to disk):
   ```powershell
   python -B scripts_recipe/rebuild.py --game "D:\SteamLibrary\steamapps\common\Victoria 3\game" --progress
   ```
   Expected output: `13 scripts reconstructed and checked in memory.`

2. Materialize and SHA-256 verify the local mod pair under `scripts_recipe/built/` (gitignored):
   ```powershell
   python -B scripts_recipe/rebuild.py --game "D:\SteamLibrary\steamapps\common\Victoria 3\game" --progress --write
   ```
   This creates and verifies two independent mod directories:
   - `scripts_recipe/built/v3_support_order` (12 files: AI regional objectives, AI strategy, decrees, cultural movement, 6 pop types, AI triggers, law commitment treaty)
   - `scripts_recipe/built/v3_progress_index` (1 file: `common/scripted_progress_bars/00_victoria_progress_bars.txt`)

3. Re-verify an existing local build at any time:
   ```powershell
   python -B scripts_recipe/rebuild.py --game "D:\SteamLibrary\steamapps\common\Victoria 3\game" --progress --check
   ```

> **Note:** Do not enable these alongside `mods/v3_zero_content_perf` (overlapping files would override each other).

---

## 简体中文

本目录用于在本机从你已安装的 **《维多利亚 3》`1.15.3`（构建 `95a042d0b25`）** 原版文件，逐字节重建我们在 **1.89×–2.03×** 全年实测中核验通过的 **两包十三文件零差异脚本模组**（`v3_support_order` + `v3_progress_index`）。

- **不包含任何原版游戏脚本文件**：`changes.json` 与 `progress.json` 仅记录行号替换配方及严格的输入/输出 SHA-256 校验值。
- **零外部依赖**：仅需 Windows 原生 Python 3.10+（实测 Python 3.12 标准库），无需编译器或联网。
- **默认只读安全**：不会启动游戏，不会写入游戏安装目录或播放集；若原版文件版本或哈希不匹配则立即中止。

### 用法

1. 仅在内存中重建并核验（不写入任何文件）：
   ```powershell
   python -B scripts_recipe/rebuild.py --game "D:\SteamLibrary\steamapps\common\Victoria 3\game" --progress
   ```
   预期输出：`13 scripts reconstructed and checked in memory.`

2. 在本地 `scripts_recipe/built/` 目录生成并逐字节校验两份独立模组（已被 `.gitignore` 忽略）：
   ```powershell
   python -B scripts_recipe/rebuild.py --game "D:\SteamLibrary\steamapps\common\Victoria 3\game" --progress --write
   ```
   将生成并核验：
   - `scripts_recipe/built/v3_support_order`（12 份文件：AI 外交/地区评分、法令、文化运动、6 类人群、AI 触发器、法律条约）
   - `scripts_recipe/built/v3_progress_index`（1 份文件：`common/scripted_progress_bars/00_victoria_progress_bars.txt`）

3. 随时复检已生成的本地副本：
   ```powershell
   python -B scripts_recipe/rebuild.py --game "D:\SteamLibrary\steamapps\common\Victoria 3\game" --progress --check
   ```

> **注意：** 不要与 `mods/v3_zero_content_perf` 同时启用，两者修改部分相同脚本文件会产生覆盖。
