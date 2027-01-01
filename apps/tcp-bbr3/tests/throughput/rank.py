import collections
import csv
import statistics as st

modes = ["stock", "r5", "on", "u", "old", "rc"]
key = ["rtt", "loss", "jitter_us", "queue", "rate", "limit", "warm", "dur"]
results = collections.defaultdict(lambda: collections.defaultdict(dict))
with open("data.csv", newline="") as source:
    for r in csv.DictReader(source):
        rows = results[tuple(r[k] for k in key)][r["mode"]]
        assert r["seed"] not in rows and float(r["sim_seconds"]) >= float(r["dur"])
        rows[r["seed"]] = int(r["bytesacked"]) * 8e-6 / float(r["sim_seconds"])
count = 0
total = collections.Counter()
win = collections.Counter()
ratios = collections.defaultdict(list)
with (
    open("throughput.csv", "w", newline="") as f,
    open("pairs.csv", "w", newline="") as p,
):
    t = csv.writer(f)
    t.writerow(key + modes + [m + "_paired_pct" for m in modes[:-1]] + ["pass"])
    w = csv.writer(p)
    w.writerow(key + ["seed", "base", "rc_Mbps", "ref_Mbps", "delta_pct"])
    for k, d in sorted(results.items(), key=lambda t: (int(t[0][0]), t[0][3], t[0][1])):
        assert set(d) == set(modes) and len(d["rc"]) >= 3
        val = [st.median(d[m].values()) for m in modes]
        gains = []
        ok = True
        for j, m in enumerate(modes[:-1]):
            assert d[m].keys() == d["rc"].keys()
            perc = []
            for s, v in sorted(d["rc"].items()):
                b = d[m][s]
                delta = (v / b - 1) * 100
                perc.append(delta)
                total[m] += 1
                win[m] += int(v > b)
                w.writerow([*k, s, m, v, b, delta])
            a = st.median(perc)
            gains.append(a)
            ratios[m].append(1 + a / 100)
            ok = (
                ok
                and a > 0.5
                and val[-1] > val[j]
                and sum(x > 0 for x in perc) > len(perc) / 2
            )
        count += int(ok)
        row = [*k, *[round(x, 3) for x in val + gains], int(ok)]
        t.writerow(row)
        print(*row[:4], "|", *row[8:15], "|", row[-1])
print("profile passes", count, "of", len(results))
for m in ratios:
    print(
        m,
        win[m],
        "of",
        total[m],
        "geomean%",
        round((st.geometric_mean(ratios[m]) - 1) * 100, 3),
    )
