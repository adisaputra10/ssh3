"""Ringkas hasil bench/lab.sh dan bench/internet.sh.
Pemakaian: python bench/stats.py berkas1 [berkas2 ...]   (baris: SKENARIO PROTOKOL METRIK NILAI OK)"""
import collections
import statistics
import sys


def pct(v, q):
    v = sorted(v)
    k = (len(v) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)


rows = collections.defaultdict(lambda: ([], 0))
for path in sys.argv[1:]:
    for line in open(path, encoding="utf-8", errors="replace"):
        f = line.split()
        if len(f) != 5:
            continue
        try:
            scen, proto, metric, val, ok = f[0], f[1], f[2], float(f[3]), f[4] == "1"
        except ValueError:
            continue
        good, bad = rows[(scen, metric, proto)]
        rows[(scen, metric, proto)] = (good + [val], bad) if ok else (good, bad + 1)

print("skenario | metrik | protokol | n | gagal | median | rata2 | sd | p5 | p95 | min | max")
print("---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:")
for (scen, metric, proto), (v, bad) in sorted(rows.items()):
    if not v:
        print(f"{scen} | {metric} | {proto} | 0 | {bad} | - | - | - | - | - | - | -")
        continue
    sd = statistics.stdev(v) if len(v) > 1 else 0
    print(f"{scen} | {metric} | {proto} | {len(v)} | {bad} | {statistics.median(v):.2f} | {statistics.mean(v):.2f} | {sd:.2f} | "
          f"{pct(v, .05):.2f} | {pct(v, .95):.2f} | {min(v):.2f} | {max(v):.2f}")
