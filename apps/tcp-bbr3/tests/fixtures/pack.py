import gzip
import os
import pathlib
import sys

base = pathlib.Path("fs")


def add(path, mode, data=b"", major=0, minor=0):
    """Append a newc entry with four-byte header and data alignment."""
    global inode
    name = path.encode() + b"\0"
    fields = [inode, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name), 0]
    inode += 1
    block = b"070701" + b"".join(f"{x:08x}".encode() for x in fields) + name
    out.write(block + b"\0" * (-len(block) % 4) + data + b"\0" * (-len(data) % 4))


inode = 1
with gzip.open(sys.argv[1], "wb", compresslevel=1) as out:
    for f in sorted(base.rglob("*")):
        n = str(f.relative_to(base))
        m = f.lstat().st_mode
        data = (
            os.readlink(f).encode()
            if f.is_symlink()
            else (f.read_bytes() if f.is_file() else b"")
        )
        if n == "init":
            data = pathlib.Path(sys.argv[2]).read_bytes()
            m = 0o100755
        add(n, m, data)
    add("dev/console", 0o020600, b"", 5, 1)
    add("dev/null", 0o020666, b"", 1, 3)
    add("dev/urandom", 0o020666, b"", 1, 9)
    add("TRAILER!!!", 0)
