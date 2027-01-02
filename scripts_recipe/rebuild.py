"""Rebuild measured packages locally from the user's own 1.15.3 files.

No game launch, download or installation. The only possible output directory
is the local 'built' directory next to this program. Running without --write
checks compatibility and reconstructs the result in memory.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

HERE=Path(__file__).resolve().parent
INPUT=HERE/"changes.json"
DEST=HERE/"built"/"v3_ai_original_build"
PROGRESS=HERE/"progress.json"
PACKS={
    "v3_ai_original_build":(12,"v3infra.codex.aiconstruction"),
    "v3_support_order":(12,"v3infra.codex.supportorder"),
    "v3_progress_index":(1,"v3infra.codex.progressindex"),
}
PAIR=("v3_support_order","v3_progress_index")
DEFAULT=Path(r"D:\SteamLibrary\steamapps\common\Victoria 3\game")
METADATA=".metadata/metadata.json"


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def safe_name(name):
    if not isinstance(name,str) or not re.fullmatch(r"common/[a-z0-9_]+/[a-z0-9_]+\.txt",name):
        raise ValueError("Unexpected script path")
    if any(re.fullmatch(r"con|prn|aux|nul|com[0-9]|lpt[0-9]",p.split(".")[0]) for p in name.split("/")):
        raise ValueError("Reserved device name")
    return name


def change(raw,spec):
    if sha(raw)!=spec["original"]:raise ValueError("Installed script differs from the tested build")
    lines=raw.splitlines(keepends=True)
    out=lines.copy()
    prev=0
    for i,op in spec["replace"]:
        if type(i) is not int or not prev<i<=len(lines):raise ValueError("Invalid edit location")
        if type(op) is int and 1<=op<=len(lines):
            replacement=lines[op-1]
        elif isinstance(op,str) and len(op.splitlines(keepends=True))==1:
            replacement=op.encode("utf-8")
        else:raise ValueError("Invalid line source")
        if replacement==lines[i-1]:raise ValueError("Unnecessary replacement")
        out[i-1]=replacement
        prev=i
    result=b"".join(out)
    if not prev or sha(result)!=spec["result"]:raise ValueError("Reconstructed script does not match measurement")
    return result


def render(game,recipe,package=DEST.name):
    size,tag=PACKS[package]
    if recipe["build"]!="95a042d0b25" or recipe["version"]!="1.15.3":
        raise ValueError("Unexpected build")
    game=game.resolve(strict=True)
    files={}
    for name,spec in recipe["files"].items():
        path=game/safe_name(name)
        if not path.is_file() or path.resolve()!=path or path.stat().st_size>4*1024*1024:
            raise ValueError("Missing or redirected local file: "+name)
        try:files[name]=change(path.read_bytes(),spec)
        except ValueError as e:raise ValueError(f"{name}: {e}") from e
    if len(files)!=size:raise ValueError("Unexpected number of local scripts")
    meta=recipe["metadata"].encode("utf-8")
    if sha(meta)!=recipe["metadata_sha256"]:raise ValueError("Unexpected metadata")
    obj=json.loads(meta)
    if (obj.get("id")!=tag or obj.get("game_id")!="victoria3"
            or obj.get("supported_game_version")!=recipe["version"]):
        raise ValueError("Unexpected game or mod")
    files[METADATA]=meta
    return files


def destination(package):
    if package not in PACKS:raise ValueError("Unknown package")
    return DEST.parent/package


def preflight(files,game,package):
    game=game.resolve(strict=True)
    root=destination(package)
    if (root.is_relative_to(game) or game.is_relative_to(root) or root.resolve()!=root
            or any(x.is_symlink() for x in (root.parent,root))):
        raise ValueError("Refusing a redirected destination or an installation path")
    if root.exists():raise FileExistsError("The local build already exists. Use --check.")
    if len(files)!=PACKS[package][0]+1 or METADATA not in files:
        raise ValueError("Unexpected destination")
    for name in files:
        if name!=METADATA:safe_name(name)
    return root


def materialize(files,game,package=DEST.name):
    root=preflight(files,game,package)
    root.mkdir(parents=True,exist_ok=False)
    for name,blob in sorted(files.items()):
        dst=root/name
        dst.parent.mkdir(parents=True,exist_ok=True)
        if dst.resolve()!=dst:raise ValueError("Redirected script path")
        with dst.open("xb") as f:f.write(blob)


def verify(files,package=DEST.name):
    root=destination(package)
    if root.resolve()!=root or not root.is_dir():raise ValueError("Missing local build")
    found=set()
    for path in root.rglob("*"):
        if path.is_symlink() or path.resolve()!=path:raise ValueError("Redirected local file")
        if path.is_dir():continue
        name=path.relative_to(root).as_posix()
        if name not in files or files[name]!=path.read_bytes():
            raise ValueError(f"Unexpected or changed file: {name}")
        found.add(name)
    if found!=set(files):raise ValueError("Missing output files")


def render_pair(game,recipes):
    if tuple(recipes)!=PAIR:raise ValueError("Unexpected package order")
    files={k:render(game,v,k) for k,v in recipes.items()}
    a,b=(set(values)-{METADATA} for values in files.values())
    if a&b or len(a|b)!=13:raise ValueError("Overlapping package paths")
    return files


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--game",type=Path,default=DEFAULT,help="Directory containing the installed common folder")
    p.add_argument("--progress",action="store_true",help="Use the 13 scripts in the d83 to d88 comparison")
    actions=p.add_mutually_exclusive_group()
    actions.add_argument("--write",action="store_true",help="Create a new, local, uninstalled build")
    actions.add_argument("--check",action="store_true",help="Also verify a previously built local copy")
    args=p.parse_args()
    source=PROGRESS if args.progress else INPUT
    if source.resolve()!=source or source.stat().st_size>131072:raise ValueError("Unexpected recipe path or size")
    recipe=json.loads(source.read_text(encoding="utf-8"))
    packages=render_pair(args.game,recipe) if args.progress else {DEST.name:render(args.game,recipe)}
    print(sum(len(v)-1 for v in packages.values()),"scripts reconstructed and checked in memory.")
    if args.write:
        for name,files in packages.items():preflight(files,args.game,name)
        for name,files in packages.items():materialize(files,args.game,name)
    if args.write or args.check:
        for name,files in packages.items():
            verify(files,name)
            print("Verified",destination(name))


if __name__=="__main__":main()
