<div align="center">

<img src="docs/cover.png" width="340" alt="封面：指针冲进红区的黄铜蒸汽压力表">

# Victoria 3 Ultimate Optimization

**面向《维多利亚 3》（1.15.3）的一键性能优化方案：零内容改动、零规则改动。**<br>
双击 `install.bat` 即可一键安装完整的 **1.89×–2.03× 核验优化栈**（原生 C++20/AVX2 引擎优化器 + 经 SHA-256 核验的 13 文件 `d84` 脚本包 + Tick Pacing，**不跳过 UI 帧**，**12 个月存档逐字节一致**）。适用于 Windows 上 Steam 版。

![游戏版本](https://img.shields.io/badge/Victoria%203-1.15.3-7a1f2b)

[English](README.md) · [简体中文](README.zh-CN.md)

</div>

## 安装

1. **[下载 ZIP](https://github.com/YJLi-new/Victoria-3-Ultimate-Optimization/archive/refs/heads/main.zip)** 并解压。
2. 关闭游戏，双击 **`install.bat`**。如果 Windows 提示文件来自网络，点“更多信息”，再点“仍要运行”（或直接点“运行”）。
3. 打开 Steam，用桌面上新出现的快捷方式 **Victoria 3 Ultimate Optimization** 进入游戏。

这样就好了。双击 `install.bat` 时，安装程序会自动完成：
1. 直接用纯 PowerShell 从你本机 1.15.3 原版文件重建并逐字节 SHA-256 校验 **13 文件 `d84` 脚本包**（`v3_support_order` + `v3_progress_index`，无需安装 Python；若游戏文件版本不同则自动回退到内置 `Script Performance`）。
2. 自动安装 **原生 C++20/AVX2 引擎优化器**（`v3opt_proto.dll` + `v3_mem_launcher.exe`，核验掩码 `4779519`）：若你已在本地 `native/build/Release/` 自行编译则优先使用本地产物；否则自动从 [GitHub Release `v2.0-native`](https://github.com/YJLi-new/Victoria-3-Ultimate-Optimization/releases/tag/v2.0-native) 下载并强制校验 SHA-256（离线时若本机装有 MSVC + CMake 也会自动编译，否则优雅回退为仅启用 mod）。
3. 安装 **Tick Pacing** 并创建桌面快捷方式 **Victoria 3 Ultimate Optimization**，全程不修改游戏安装目录、存档和播放集。

想全部卸载（包括 mod、原生二进制、日志和快捷方式），双击 `uninstall.bat`。

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/chart-zh-dark.svg">
  <img src="docs/chart-zh-light.svg" width="800" alt="模拟一个游戏年的用时：原版 122.4 秒，装上两个 mod 76.1 秒">
</picture>

<sub>1836 年全年，所有国家由 AI 操作；1280×720 窗口、最低画质，测试电脑是 i7-13620H 加 RTX 5070 笔记本显卡。<br>其他画面设置和更晚的年份，结果可能不同。测试用的是 Script Performance 7.0；现在下载到的是 7.1.1，还没有计时。</sub>

</div>

## 两个 mod

| | 作用 | 代价 |
|---|---|---|
| **Tick Pacing** | 5 速时，游戏不再在一个 tick 中途停下来重画屏幕。暂停、降速或打开侧边面板后，约 1 秒内恢复正常。 | 5 速时画面帧率下降，较重的 tick 上可能卡顿，最长约 1 秒 |
| **Script Performance** | 重写了 21 个游戏脚本文件，用更少的计算得到相同的结果。地图上画的细节也更少。 | 没有泛光、阴影和城市烟雾；缩小地图时，船只、军队和建筑更早消失；地图标记、旗帜和提醒刷新变慢 |

大部分提速来自 Tick Pacing。在一个月的测试里，单用 Script Performance 只省约 2% 到 4%。

## 原生引擎优化器 + 十三文件脚本配方（1.89×–2.03×，已内置一键安装）

双击 `install.bat` 会自动完成以下两项组件的安装与校验（普通玩家无需安装 Python 或编译器；同时也公开完整源码与配方供审查和自编译）：

- **[`native/`](native/README.md)**：C++20/AVX2 内存内引擎优化器（`v3opt_proto.dll`）、支持玩家启动模式（`--play-mode`）的启动器（`v3_mem_launcher.exe`）、离线自测套件（`v3opt_selftest.exe`）以及独立 AVX2/CUDA Roofline 基准测试。预编译二进制托管于 [GitHub Release `v2.0-native`](https://github.com/YJLi-new/Victoria-3-Ultimate-Optimization/releases/tag/v2.0-native)（Git 源码分支不含二进制），下载时强制核对固定 SHA-256；若你自行在 `native/build/Release/` 编译，`install.bat` 会优先采用你的本地产物。
- **[`scripts_recipe/`](scripts_recipe/README.md)**：零分发原版资源的 SHA-256 脚本配方（`progress.json`、`changes.json`、`rebuild.py`），直接从你本机 1.15.3 原版文件逐字节重建并校验两包 13 文件 `d84` 脚本模组（`v3_support_order` + `v3_progress_index`）。`install.bat` 已内置纯 PowerShell 5.1 实现。

在 12 个月完整全年观察对照（1836-04-03 至 1837-04-03，共 1,460 个步进间隔，720p DX11、正常音频、12 次月存、**0 界面跳过**）中，核验组合 `4779519`（60 ms 主锁节拍 + 无损 DEFLATE 级别 1）配合 13 文件 `d84` 配方实测如下：

| 测试组 | 局数 | 原版用时 (s) | 优化用时 (s) | 全年倍速 | 午夜倍速 | 存档一致性 |
|---|---|---:|---:|---:|---:|---|
| 四组全年汇总（[`v18a1_four`](docs/v18a1_annual_report.md)） | 4 对 | 95.878 | 50.727 | **1.8901×** | 1.8445× | 12/12 月存解压正文逐字节一致（`974,352,397 B`） |
| 同轮次全年复测（`d316–321`） | 2 对 | 119.759 | 59.077 | **2.0272×** | 1.9810× | 12/12 月存与原版 `d300` 逐字节一致 |

完整拆解与原始数据见 [`docs/v18a1_annual_report.md`](docs/v18a1_annual_report.md) 与 [`data/benchmarks_v18a1.csv`](data/benchmarks_v18a1.csv)。

## 开玩之前

- **请开新战役。** 把这些 mod 加进已有存档，预计会让该存档失去成就资格。
- **和其他 mod 一起用：** 如果你启用了会改规则的 mod，快捷方式会保留它们，并关闭 Script Performance，因为它只在没有其他 mod 的游戏上检查过。
- **游戏更新后：** 只要版本不是 1.15.3，快捷方式会自动关闭 1.15.3 脚本包和原生引擎优化器（`v3opt_proto.dll` 自身也会再次核验 1.15.3 PE 时间戳）；不是 1.15 时，全部优化都不启用。
- **杀毒软件 / Windows Defender 提示：** 由于 `v3_mem_launcher.exe` 采用纯内存加载（不改磁盘文件），部分杀软可能触发启发式误报。`install.bat` 下载的每个二进制都会做固定 SHA-256 校验；如果你更放心自行编译，可直接按 [`native/README.md`](native/README.md) 编译，然后重跑 `install.bat`，安装程序会自动使用你本地的 `native/build/Release/` 产物。
- **铁人和多人模式：** 提速会很小，因为游戏在这两种模式下禁止 Tick Pacing 用到的命令。我们还没有测试过这两种模式。
- **习惯用 Paradox 启动器？** 需要先把两个 mod 加入播放集，否则不会生效。启动器不会做上面这些检查：游戏更新后，或使用会改规则的 mod 时，请自己把 Script Performance 移出播放集。
- **“文档”文件夹的路径里有中文或其他非英文字符？**（例如用户名是中文）请用快捷方式，不要用启动器。游戏读不了这种路径里的 mod 文件，所以安装程序会把它们放到游戏旁边的 `Victoria 3 Faster Ticks` 文件夹；如果不行，就放到 `C:\ProgramData`。最早上传的版本没有这样做，会让游戏出错：**如果你下载的 ZIP 里，README 没有这一段，请重新下载并运行 `install.bat`。**

## 会改变游戏吗？

设计上不会。用同一个随机种子跑三个月，原版和 Script Performance 7.1 写出的存档一致：510 万行里，只有运行信息和一个 AI 字段不同，而两局原版之间，这个字段也会不同。这只是一次比较，没有包含 Tick Pacing。Tick Pacing 只改变重画屏幕的时机，但还没有比较过它的存档。

之后又做了一次独立的逐行复查，发现有一处改动在少数情况下会影响 AI 的行为。这一处和另外两处较小的改动都已去掉。这里发布的 7.1.1 就是去掉这三处之后的 7.1；它完整跑过一局短测试（1836 年 1 月到 3 月），mod 由这个安装程序装好，“文档”用的是中文路径；两个 mod 都正常工作，没有新增报错。它的速度、存档和更长的战役还没有比较过。如果发现异常，欢迎提 issue。

## 更多

<details>
<summary><b>详细测试结果</b></summary>

<br>

模拟一个游戏年的秒数，均值 ± 标准差。同一轮测试里，原版和 mod 交替运行。

| 轮次 | 配置 | 声音、日志 | 局数 | 秒 | 比原版 |
|---|---|---|---|---|---|
| B | 原版 | 开 | 3 | 122.4 ± 3.0 | |
| B | 两个 mod，与快捷方式的启动方式相同 | 开 | 1 | 76.1 | **−38%** |
| B | Script Performance + 游戏自带开关* | 开 | 3 | 75.3 ± 2.2 | **−38%** |
| C | 原版 | 开 | 3 | 125.0 ± 3.4 | |
| C | 两个 mod | 关 | 3 | 68.8 ± 1.5 | **−45%** |
| C | Script Performance + 游戏自带开关* | 关 | 3 | 68.3 ± 2.0 | **−45%** |

\* Tick Pacing 只在 5 速、没开面板时做的事，`--disable_renderframeifneeded` 会一直做。它在铁人模式下应该也有效，但我们没有测试过。两者只能选一个，不要同时用。

- 这些测试用的是 Script Performance 7.0（B 轮）和 7.1（C 轮）。所有 mod 局还用了 `--random_log_override=0`，快捷方式会自动加上它。每局都是每年存档一次。
- “关”指关掉声音和大部分日志。原版只在两者都开着时计过时，所以 −45% 也包含关掉它们的效果。安装程序不会动你的声音和日志。
- Tick Pacing 单独的效果只比较过一次（D 轮），而且那局原版异常慢，只能当作线索。
- A 到 D 四轮共 39 局一整年的数据在 [`data/benchmarks.csv`](data/benchmarks.csv)，更早版本的测试没有收录。

</details>

<details>
<summary><b>自己验证</b></summary>

<br>

只需要 Python 3，不用装别的。

```bash
python tools/show_changes.py "D:/SteamLibrary/steamapps/common/Victoria 3" --diff   # 列出每一行脚本改动
python tools/compare_saves.py vanilla.v3 modded.v3                                  # 比较两份同种子的文本存档
python tools/tick_time.py "<用户目录>/logs"                                          # 计算一局的模拟用时
```

</details>

<details>
<summary><b>试过但没用的办法</b></summary>

<br>

- **把线程挪到快核心上。** 游戏本来就用很多线程（测试电脑上是 18 个工作线程）。手动调度后，单局对比是约 128 秒，不调度是 94 秒。
- **GPU 和 TensorFlow。** 在游戏外的独立微基准测试中，只有数据量较大、并且已经在显存里时显卡才明显更快；在小批量逐 tick 数据上，算上显存往返拷贝时间后优势就基本抵消了。
- **DirectX 12。** 我们只试过一次，1.15.3 启动后立刻退出。

</details>

**接下来：** 在 1.89×–2.03× 基础上继续推进引擎级并行化、主线程锁交接优化、存档序列化剖析与中后期战役验证。

## 致谢与许可

我们自己的代码采用 [MIT 许可](LICENSE)。`mods/v3_zero_content_perf` 中修改过的脚本和着色器源自《维多利亚 3》。
