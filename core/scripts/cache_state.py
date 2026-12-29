#!/usr/bin/env python3
"""Fingerprint cache payloads, and combine immutable dependency downloads from both runners."""
import argparse
import hashlib
import json
import os
import shutil
from pathlib import Path


def tree(root, include=lambda name: True):
    """Compare relative names and contents, not extraction times or absolute runner paths."""
    result = {}
    if not root.is_dir():
        return result
    for folder, _, names in os.walk(root):
        for name in names:
            path = Path(folder) / name
            if not include(path.relative_to(root).as_posix()) or path.is_symlink() or not path.is_file():
                continue
            h = hashlib.sha256()
            with path.open("rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
            result[path.relative_to(root).as_posix()] = h.hexdigest()
    return result


def digest(files):
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def downloads(kind, root):
    # Only versioned objects. Never merge registry indexes, locks, Git worktrees or sumdb state.
    return tree(root, lambda name: allowed(kind, name))


def allowed(kind, name):
    if kind == "gomod":
        return "/@v/" in name and name.endswith((".zip", ".ziphash", ".mod", ".info"))
    if kind == "cargo":
        return name.endswith(".crate")
    return False


def delta(kind, root, before, out):
    changed = False
    for name, value in downloads(kind, root).items():
        if before.get(name) == value:
            continue
        dest = out / kind / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, dest)
        changed = True
    return changed


def merge(kind, root, inputs):
    """A single writer combines the deltas; conflicting immutable objects never win by order."""
    current = downloads(kind, root)
    base = digest(current)
    for marker in inputs.glob(f"*/{kind}.base"):
        if marker.read_text() != base:
            raise ValueError(f"{kind}: previous snapshot absent or changed; refusing partial replacement")
    additions = {}
    for directory in sorted(inputs.glob(f"*/{kind}")):
        for name, value in downloads(kind, directory).items():
            if name in current:
                if current[name] != value:
                    raise ValueError(f"different contents for {kind}/{name}")
                continue
            current[name] = value
            additions[name] = directory / name
    for name, path in additions.items():
        dest = root / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
    print(f"{kind}: merged {len(additions)} new files, {len(current)} total")
    return digest(current) if additions else ""


def payload(kind, root):
    if kind == "ccache":
        # ccache -z / -s touch statistics even when every compiled object was reused.
        return tree(root, lambda name: Path(name).name not in ("stats", "CACHEDIR.TAG")
                    and not name.startswith("tmp/"))
    return tree(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("op", choices=("before", "after", "merge"))
    parser.add_argument("paths", nargs="+", help="name=directory")
    args = parser.parse_args()
    work = Path(os.environ["RUNNER_TEMP"])
    changed = []
    for item in args.paths:
        kind, location = item.split("=", 1)
        root = Path(location).expanduser()
        shared = kind in ("gomod", "cargo")
        state = work / f"cache-before-{kind}.json"
        if args.op == "before":
            if shared:
                matched = os.getenv(f"{kind.upper()}_KEY", "")
                # One-time import of the old per-target download objects.
                data = downloads(kind, root) if matched.startswith(f"prebuild-{kind}-shared-") else {}
            else:
                data = digest(payload(kind, root))
            state.write_text(json.dumps(data))
            continue
        if args.op == "merge":
            result = merge(kind, root, work / "incoming")
        else:
            before = json.loads(state.read_text())
            if shared:
                result = "changed" if delta(kind, root, before, work / "delta") else ""
                if result and before:
                    (work / "delta" / f"{kind}.base").write_text(digest(before))
            else:
                files = payload(kind, root)
                after = digest(files)
                result = after if files and before != after else ""
        print(f"{kind}: {result or 'no changes'}")
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print(f"{kind}={result}", file=output)
        if shared and result:
            changed.append(kind)
    if args.op == "after" and changed:
        # Matrix outputs are merged by name, not by completion order.
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print(os.environ["TARGET_ARCH"] + "=" + ",".join(changed), file=output)


if __name__ == "__main__":
    main()
