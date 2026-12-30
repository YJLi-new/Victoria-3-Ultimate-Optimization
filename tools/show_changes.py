"""Show exactly what the script mod changes, compared with your own copy of the game.

    python show_changes.py "D:/SteamLibrary/steamapps/common/Victoria 3"          summary
    python show_changes.py "D:/SteamLibrary/steamapps/common/Victoria 3" --diff   full diff
"""
import difflib
import sys
from pathlib import Path

if len(sys.argv) < 2:
    sys.exit(__doc__)
game = Path(sys.argv[1]) / "game"
mod = Path(__file__).resolve().parent.parent / "mods" / "v3_zero_content_perf"
if not game.is_dir():
    sys.exit(f"not a Victoria 3 folder: {game.parent}")


def lines(path):
    return path.read_text(encoding="utf-8-sig").splitlines()


for f in sorted(p for p in mod.rglob("*") if p.is_file() and ".metadata" not in p.parts):
    name = f.relative_to(mod).as_posix()
    if not (game / name).exists():
        print(f"{'new file':>12}  {name}")
        continue
    diff = list(difflib.unified_diff(lines(game / name), lines(f), "vanilla/" + name, "mod/" + name, lineterm=""))
    plus = sum(x.startswith("+") for x in diff[2:])
    minus = sum(x.startswith("-") for x in diff[2:])
    print(f"{f'+{plus} -{minus}':>12}  {name}")
    if "--diff" in sys.argv:
        print("\n".join(diff), "\n")
