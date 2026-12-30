"""Compare two text save games line by line.

    python compare_saves.py vanilla.v3 modded.v3

To make such saves, run both games with the same --seed and with --debug_mode
(it writes saves as plain text). Always compare vanilla with vanilla first: a few
lines differ between two identical runs.
"""
import sys
from collections import Counter

IDS = (b"playthrough_id=", b"packed_date_time=", b"real_date=", b"mods=")   # differ in every run

if len(sys.argv) != 3:
    sys.exit(__doc__)
saves = []
for name in sys.argv[1:]:
    with open(name, "rb") as f:
        data = f.read()
    if not data.startswith(b"SAV") or b"meta_data={" not in data[:200]:
        sys.exit(f"{name}: not a text save, see the note at the top of this file")
    saves.append([x for x in data.split(b"\n")[1:] if not x.strip().startswith(IDS)])
a, b = saves
print(f"{len(a):,} and {len(b):,} lines compared")
if len(a) != len(b):
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    sys.exit(f"DIFFERENT: the number of lines differs, first difference near line {i:,}")
diff = Counter(x.split(b"=")[0].strip().decode(errors="replace") for x, y in zip(a, b) if x != y)
print("identical" if not diff else "different lines by key: " + ", ".join(f"{k} x{n}" for k, n in diff.most_common(20)))
