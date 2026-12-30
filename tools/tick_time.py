"""Seconds the game spent simulating, from its own timer logs.

    python tick_time.py "<user folder>/logs" ["<another run>/logs" ...]

The game writes logs/gametimer_*.tsv by itself. This adds up the "Day" rows,
so loading and menus are not counted.
"""
import re
import sys
from pathlib import Path

if len(sys.argv) < 2:
    sys.exit(__doc__)
for arg in sys.argv[1:]:
    files = sorted(Path(arg).rglob("gametimer_*.tsv"))
    if not files:
        print(f"{arg}: no gametimer_*.tsv found")
    for f in files:
        rows = re.findall(r"^(\S+)\s+Day\s+([\d.]+)", f.read_text(encoding="utf-8", errors="replace"), re.M)
        if rows:
            print(f"{sum(float(s) for _, s in rows):8.2f} s  {len(rows)} ticks up to {rows[-1][0]}  {f}")
