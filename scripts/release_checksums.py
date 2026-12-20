"""Write checksums for the exact release assets and verify published digests."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


def manifest(paths):
    result = {}
    for path in paths:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", path.name) or path.name in result:
            raise ValueError(f"invalid or duplicate asset name: {path.name}")
        with path.open("rb") as asset:
            result[path.name] = hashlib.file_digest(asset, "sha256").hexdigest()
    return result


def write(destination, paths):
    sums = manifest(paths)
    with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", dir=destination.parent, delete=False) as tmp:
        pending = Path(tmp.name)
        tmp.write("".join(f"{sums[name]}  {name}\n" for name in sorted(sums)))
    try:
        pending.replace(destination)
    finally:
        pending.unlink(missing_ok=True)


def read(destination):
    sums = {}
    for line in destination.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if match is None or match[2] in sums or match[2] in {".", ".."}:
            raise ValueError(f"invalid or duplicate checksum entry: {line!r}")
        sums[match[2]] = match[1]
    if not sums:
        raise ValueError("empty checksum manifest")
    return sums


def verify(destination, assets):
    expected = read(destination)
    with destination.open("rb") as source:
        expected[destination.name] = hashlib.file_digest(source, "sha256").hexdigest()
    seen = set()
    for asset in assets:
        name = asset["name"]
        if name in seen or name not in expected or asset.get("digest") != f"sha256:{expected[name]}":
            raise ValueError(f"unexpected, duplicate or mismatched published asset: {name}")
        seen.add(name)
    if missing := expected.keys() - seen:
        raise ValueError(f"missing published assets: {', '.join(sorted(missing))}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("write")
    generate.add_argument("destination", type=Path)
    generate.add_argument("assets", type=Path, nargs="+")
    published = commands.add_parser("verify")
    published.add_argument("destination", type=Path)
    published.add_argument("tag")
    args = parser.parse_args()
    try:
        if args.command == "write":
            write(args.destination, args.assets)
        else:
            release = json.loads(subprocess.check_output(["gh", "api", f"repos/dreadl0ck/netcap/releases/tags/{args.tag}"]))
            verify(args.destination, release["assets"])
    except (ValueError, OSError, subprocess.CalledProcessError) as err:
        parser.exit(1, f"release checksums: {err}\n")


if __name__ == "__main__":
    main()
