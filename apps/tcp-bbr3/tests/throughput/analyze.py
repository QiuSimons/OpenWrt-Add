import csv
import re
import sys
from pathlib import Path

cols = [
    "batch",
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
    "jitter_us",
    "good",
    "srtt95",
    "minrtt",
    "ret",
    "tx",
    "cwnd",
    "mss",
    "nsamples",
    "retpct",
    "sim_seconds",
    "bytesacked",
    "rwnd_limited_us",
    "sndbuf_limited_us",
    "netem_drops",
    "queue_drops",
    "cubic",
    "cubic_p95",
]
out = []
for filename in sys.argv[1:]:
    for line in Path(filename).read_text().splitlines():
        a = line.split()
        log = Path(a[0] + ".log")
        s = log.read_text(errors="replace").splitlines()
        assert "FINISH:0" in s, log
        ix = next(i for i, r in enumerate(s) if r.startswith("METRIC bbr3 "))
        m = s[ix].split()[2:]
        assert int(m[4]) > 0
        assert abs(float(m[2]) - (int(a[1]) - int(a[10]) / 1000)) < max(
            10, int(a[1]) / 3
        ), log
        details = [
            dict(w.split("=") for w in r.split()[1:])
            for r in s
            if r.startswith("DETAIL ")
        ]
        d = next(
            t
            for t in details
            if abs(float(m[0]) - 8e-6 * int(t["bytes"]) / float(t["elapsed"])) < 0.002
        )
        cubic = next(
            (x.split()[2:4] for x in s if x.startswith("METRIC cubic ")), ["", ""]
        )
        if a[5] == "dual":
            assert float(cubic[0]) > 0 and len(details) == 2, log
            assert any(
                abs(float(cubic[0]) - 8e-6 * int(t["bytes"]) / float(t["elapsed"]))
                < 0.002
                for t in details
            ), log
        expected = {
            "old": ["100", "Y"],
            "u": ["5000", "75"],
            "rc": ["N"],
            "stock": ["N"],
            "on": ["Y"],
            "r5": [],
        }
        before = s.index("reno cubic bbr3")
        exp = expected[a[4]]
        assert s[before - len(exp) : before] == exp, log
        assert any(l.startswith("CASE " + a[0] + " ") for l in s), log
        assert a[2] != "b3" or any("loss gemodel" in l for l in s), log
        assert not any(
            "Call Trace:" in l or "BUG:" in l or "Kernel panic" in l for l in s
        ), log
        if a[5] == "step":
            assert (
                "RATE20" in s
                and "RATE100" in s
                and any("rate 20Mbit" in x for x in s)
                and any("rate 100Mbit" in x for x in s)
            ), log

        drops = re.findall(r"dropped ([0-9]+)", chr(10).join(s))
        assert len(drops) >= 2
        result = (
            [Path(filename).stem]
            + a
            + m
            + [
                100 * int(m[3]) / int(m[4]),
                d["elapsed"],
                d["bytes"],
                d["rwndlimited"],
                d["sndbuflimited"],
                *drops[:2],
                *cubic,
            ]
        )
        assert len(result) == len(cols)
        out.append(dict(zip(cols, result)))
with open("data.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=cols)
    w.writeheader()
    w.writerows(out)
print("valid", len(out))
