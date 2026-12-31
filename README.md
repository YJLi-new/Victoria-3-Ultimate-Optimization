<div align="center">

<img src="docs/cover.png" width="340" alt="Cover: a brass steam gauge with its needle in the red zone">

# Victoria 3 Ultimate Optimization

**A one-click mod pack that made Victoria 3 simulate about 1.6 times as fast in our tests.**<br>
No new content, no changed rules. For version 1.15.3 on Windows with Steam.

![Game version](https://img.shields.io/badge/Victoria%203-1.15.3-7a1f2b)
![Status](https://img.shields.io/badge/status-experimental-orange)
![Tested](https://img.shields.io/badge/timed-first%20game%20year%20only-lightgrey)

[English](README.md) · [简体中文](README.zh-CN.md)

</div>

## Install

1. **[Download the ZIP](https://github.com/YJLi-new/Victoria-3-Ultimate-Optimization/archive/refs/heads/main.zip)** and extract it.
2. Close the game and double-click **`install.bat`**. If Windows warns about a downloaded file, choose *More info*, then *Run anyway* (or just *Run*).
3. Open Steam and play with the new desktop shortcut **Victoria 3 Ultimate Optimization**.

That is all. The shortcut starts the game directly with the mods on, so there is nothing to set in the Paradox launcher. The first start takes longer than usual, because the game prepares about 60 changed shaders once. The installer does not touch the game's files, your saves or your playsets. To remove everything, double-click `uninstall.bat`.

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/chart-dark.svg">
  <img src="docs/chart-light.svg" width="800" alt="Time to simulate one in-game year: vanilla 122.4 seconds, with both mods 76.1 seconds">
</picture>

<sub>The year 1836 with every country run by the AI, in a 1280×720 window with the lowest graphics settings, on an i7-13620H with an RTX 5070 Laptop.<br>Other settings and later years may give other results. Measured with Script Performance 7.0; the download has 7.1.1, which has not been timed.</sub>

</div>

## The two mods

| | What it does | What you give up |
|---|---|---|
| **Tick Pacing** | At speed 5 the game no longer stops in the middle of a tick to redraw the screen. When you pause, slow down or open a side panel, normal drawing is back within about a second. | Fewer frames per second at speed 5, and short freezes of up to about a second on heavy ticks |
| **Script Performance** | 21 of the game's script files, rewritten to reach the same results with less work. It also draws less detail on the map. | No bloom, shadows or city smoke. Ships, armies and buildings disappear sooner as you zoom out. Map markers, flags and alerts refresh less often |

Most of the speed-up comes from Tick Pacing. In one-month runs, Script Performance alone saved about 2 to 4%.

## Before you play

- **Start a new campaign.** Adding these mods to an existing save is expected to disable achievements in that save.
- **With other mods:** if you use mods that change game rules, the shortcut keeps them on and leaves Script Performance off, because it was only checked against the plain game.
- **After a game update:** the shortcut leaves Script Performance off on any version other than 1.15.3, and both mods off outside 1.15.
- **Ironman and multiplayer:** expect little gain. The game blocks the command that Tick Pacing uses there. We have not tested these modes.
- **Prefer the Paradox launcher?** The mods do nothing there until you add both to your playset. The launcher does not make the checks above, so take Script Performance out yourself after a game update or when you use mods that change rules.
- **Documents folder with non-English characters** (such as a Chinese user name): use the shortcut, not the launcher. The game cannot read mod files in such a folder, so the installer puts them into `Victoria 3 Faster Ticks` next to the game, or into `C:\ProgramData` if that is not possible. The very first upload did not do this and broke the game: **if the README in your ZIP does not have this paragraph, download it again and run `install.bat`.**

## Does it change the game?

It is built not to. With the same random seed, vanilla and Script Performance 7.1 wrote matching saves after three in-game months: out of 5.1 million lines, only run details and one AI field differed, and that field also differs between two vanilla runs. That was a single comparison, without Tick Pacing. Tick Pacing only changes when the screen is redrawn, but its saves have not been compared.

A separate line-by-line review then found one edit that could change AI behaviour in rare situations. It was removed, along with two smaller ones. The version here, 7.1.1, is 7.1 without those three edits. It has completed one short run, January to March 1836, with the mods set up by this installer and a Documents folder with a Chinese name. Both mods worked and there were no new errors. Its speed, its saves and longer campaigns have not been compared yet. If you see something odd, please open an issue.

## More

<details>
<summary><b>Detailed results</b></summary>

<br>

Seconds of simulation for one in-game year, mean ± standard deviation. Vanilla and modded runs alternated within a session.

| Session | Setup | Sound, logs | Runs | Seconds | Against vanilla |
|---|---|---|---|---|---|
| B | Vanilla | on | 3 | 122.4 ± 3.0 | |
| B | Both mods, as the shortcut starts them | on | 1 | 76.1 | **−38%** |
| B | Script Performance + the game's own switch* | on | 3 | 75.3 ± 2.2 | **−38%** |
| C | Vanilla | on | 3 | 125.0 ± 3.4 | |
| C | Both mods | off | 3 | 68.8 ± 1.5 | **−45%** |
| C | Script Performance + the game's own switch* | off | 3 | 68.3 ± 2.0 | **−45%** |

\* `--disable_renderframeifneeded` does all the time what Tick Pacing does only at speed 5 with no panel open. It should also work in ironman, which we have not tested. Use one or the other, never both.

- These runs used Script Performance 7.0 (session B) and 7.1 (session C). All modded runs also used `--random_log_override=0`, which the shortcut sets for you. Every run saved once a year.
- "Off" means no sound and most log files turned off. Vanilla was only timed with both on, so the −45% includes their effect. The installer leaves your sound and logs alone.
- Tick Pacing on its own has one comparison (session D). Its vanilla run was unusually slow, so treat it as a hint.
- The 39 one-year runs of sessions A to D are in [`data/benchmarks.csv`](data/benchmarks.csv). Earlier runs with older versions are not included.

</details>

<details>
<summary><b>Check it yourself</b></summary>

<br>

These need Python 3 and nothing else.

```bash
python tools/show_changes.py "D:/SteamLibrary/steamapps/common/Victoria 3" --diff   # every changed script line
python tools/compare_saves.py vanilla.v3 modded.v3                                  # compare two same-seed text saves
python tools/tick_time.py "<user folder>/logs"                                      # simulation time of a run
```

</details>

<details>
<summary><b>What did not help</b></summary>

<br>

- **Moving threads to the fast cores.** The game already uses many threads (18 workers on the test PC). Steering them by hand took about 128 seconds instead of 94 in our single comparison.
- **The GPU and TensorFlow.** A mod cannot run such code. In separate tests outside the game, the graphics card was clearly faster only on large batches already in its memory. Copying the data used up most or all of that lead.
- **DirectX 12.** In our one attempt, 1.15.3 exited right after starting.

</details>

**Next:** a timed year with 7.1.1, a late campaign, and Script Performance 8.0, which is written but has not passed its same-seed test yet.

## Credits and licence

Our own code is under the [MIT licence](LICENSE). The script and shader files in `mods/v3_zero_content_perf` are modified Victoria 3 files. They remain © Paradox Interactive and are shared as a non-commercial mod under its [User Agreement](https://legal.paradoxplaza.com/eula?locale=en). This project is not affiliated with Paradox Interactive.
