import concurrent.futures
import os
import pathlib
import re
import signal
import subprocess
import sys
import time

P = pathlib.Path
cmd = [
    sys.argv[3],
    "mem=1400M",
    "initrd=" + os.path.abspath("bench.gz"),
    "con0=fd:0,fd:1",
    "con=null",
    "ssl=null",
    "quiet",
    "panic=1",
    "log_buf_len=2M",
]
cmd += ["time-travel=inf-cpu", "time-travel-start=1800000000000000000"]


def run(row):
    x = row.split()
    if len(x) != 11 or not re.fullmatch(r"[a-zA-Z0-9_]+", x[0]):
        raise ValueError(f"Invalid case: {row!r}")
    name = x[0]
    log = P(name + ".log")
    assert not log.exists(), name
    p = (
        cmd
        + ["umid=" + name]
        + [
            "lab_" + k + "=" + v
            for k, v in zip(
                [
                    "id",
                    "rtt",
                    "loss",
                    "seed",
                    "mode",
                    "queue",
                    "rate",
                    "limit",
                    "warm",
                    "dur",
                    "jitter",
                ],
                x,
            )
        ]
    )
    start = time.monotonic()
    with log.open("x") as f:
        proc = subprocess.Popen(
            p,
            stdin=subprocess.DEVNULL,
            stdout=f,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env=dict(os.environ, TMPDIR=os.getcwd()),
        )
        try:
            proc.wait(timeout=int(os.environ.get("ULIMIT", "640")))
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            print(name, "timeout")
    lines = log.read_text(errors="replace").splitlines()
    info = [
        s
        for s in lines
        if s.startswith(("METRIC ", "DETAIL ", "FINISH:", "ERR "))
        or re.match(r"^\d+,", s)
    ]
    good = (
        proc.returncode == 0
        and "FINISH:0" in info
        and any(z.startswith("METRIC bbr3") for z in info)
    )
    print(
        name,
        round(time.monotonic() - start, 1),
        proc.returncode,
        *(info if good else lines[-10:]),
        flush=True,
    )
    return good


with concurrent.futures.ThreadPoolExecutor(max_workers=int(sys.argv[2])) as pool:
    r = list(pool.map(run, P(sys.argv[1]).read_text().splitlines()))
    print("valid", sum(r), "of", len(r))
    sys.exit(not all(r))
