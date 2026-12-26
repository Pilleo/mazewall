#!/usr/bin/env python3
"""Aggregate portal-comparison CSV/TSV outputs into concise Markdown tables."""

import csv
import glob
import math
import pathlib
import sys
from collections import defaultdict


def percentile(values, pct):
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def read_kv(path):
    data = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            data[k] = v
    return data


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} EVIDENCE_DIR", file=sys.stderr)
        sys.exit(2)
    root = pathlib.Path(sys.argv[1])
    forks = sorted(glob.glob(str(root / "latency/digest-comparison/run-*")))
    env = read_kv(pathlib.Path(forks[0]) / "environment.txt")
    wave4_env = read_kv(root / "wave4/environment.txt")

    print("### Environment Fingerprint")
    print()
    print(f"- **OS / Kernel:** `{env.get('osName', 'Linux')}` `{env.get('kernel', '?')}` (`{env.get('arch', '?')}`)")
    print(f"- **CPU:** `{env.get('cpuModel', 'unknown')}` (`{env.get('availableProcessors', '?')}` logical cores)")
    print(f"- **JDK / VM:** `{env.get('javaVersion', env.get('java', '?'))}` (`{env.get('vmVersion', env.get('vm', '?'))}`)")
    print(f"- **Native worker binary present:** `{wave4_env.get('nativeBinaryPresent', 'false')}`")
    print(f"- **Source SHA:** `{(root / 'source-sha.txt').read_text(encoding='utf-8').strip()[:12]}`")
    print()

    grouped = defaultdict(list)
    for run in forks:
        with open(pathlib.Path(run) / "samples.csv", newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                grouped[(row["route"], int(row["bytes"]))].append(int(row["elapsed_ns"]))

    print("### Closed-loop latency (3 forks x 1,000 samples = 3,000 per route/size)")
    print()
    print("| Route | Input | Samples | p50 | p95 | p99 |")
    print("|---|---:|---:|---:|---:|---:|")
    for route in ["direct", "executor", "copy", "grant", "http"]:
        for size in [64, 4096]:
            vals = grouped.get((route, size), [])
            if not vals:
                continue
            print(
                f"| `{route}` | {size} B | {len(vals)} | "
                f"{percentile(vals, 50) / 1000:.2f} us | "
                f"{percentile(vals, 95) / 1000:.2f} us | "
                f"{percentile(vals, 99) / 1000:.2f} us |"
            )
    print()

    print("### Wave 3/4 physics (`PortalBlob`, multiplexing, `OneShot`, Leyden AOT, GraalVM native)")
    print()
    print("| Benchmark | Mode | Payload | Samples | p50 | p95 | p99 | Cold start p50 / p95 | Worker Mem (PSS / RSS) | Status |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---|")
    with open(root / "wave4/wave4-summary.csv", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            p50 = f"{row['p50_us']} us" if row["p50_us"] else "-"
            p95 = f"{row['p95_us']} us" if row["p95_us"] else "-"
            p99 = f"{row['p99_us']} us" if row["p99_us"] else "-"
            cold = (
                f"{row['cold_start_p50_ms']} / {row['cold_start_p95_ms']} ms"
                if row["cold_start_p50_ms"]
                else "-"
            )
            pss_raw = row.get("worker_pss_kib", "")
            rss_raw = row.get("worker_rss_kib", "")
            if pss_raw and rss_raw:
                mem = f"{int(pss_raw) / 1024:.1f} MiB PSS / {int(rss_raw) / 1024:.1f} MiB RSS"
            elif rss_raw:
                mem = f"{int(rss_raw) / 1024:.1f} MiB RSS"
            elif pss_raw:
                mem = f"{int(pss_raw) / 1024:.1f} MiB PSS"
            else:
                mem = "-"
            print(
                f"| `{row['benchmark']}` | `{row['mode']}` | {row['payload_bytes']} B | "
                f"{row['samples']} | {p50} | {p95} | {p99} | {cold} | {mem} | `{row['status']}` |"
            )
    print()

    host_only_pss_samples = []
    host_only_rss_samples = []
    mem_rows = []
    for run in sorted(glob.glob(str(root / "memory/memory-*"))):
        menv = read_kv(pathlib.Path(run) / "environment.txt")
        g = int(menv["groups"])
        w = int(menv["workersPerGroup"])
        by_sample = defaultdict(list)
        host_pss_samples = []
        with open(pathlib.Path(run) / "process-memory.tsv", newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh, delimiter="\t"):
                if g == 1 and w == 1 and row["phase"] == "host_only" and row["role"] == "host":
                    if row["pss_kib"]:
                        host_only_pss_samples.append(int(row["pss_kib"]))
                    if row["rss_kib"]:
                        host_only_rss_samples.append(int(row["rss_kib"]))
                if row["phase"] == "portal_warm_idle":
                    by_sample[row["sample"]].append(row)
                    if row["role"] == "host" and row["pss_kib"]:
                        host_pss_samples.append(int(row["pss_kib"]))
        rss_totals = []
        pss_totals = []
        for rows in by_sample.values():
            if rows and all(r["rss_kib"] for r in rows):
                rss_totals.append(sum(int(r["rss_kib"]) for r in rows))
            if rows and all(r["pss_kib"] for r in rows):
                pss_totals.append(sum(int(r["pss_kib"]) for r in rows))
        if rss_totals:
            host_pss = percentile(host_pss_samples, 50) / 1024.0 if host_pss_samples else None
            sum_pss = percentile(pss_totals, 50) / 1024.0 if pss_totals else None
            sum_rss = percentile(rss_totals, 50) / 1024.0
            mem_rows.append((g, w, host_pss, sum_pss, sum_rss))

    if mem_rows:
        host_only_rss = percentile(host_only_rss_samples, 50) / 1024.0 if host_only_rss_samples else None
        host_only_pss = percentile(host_only_pss_samples, 50) / 1024.0 if host_only_pss_samples else None
        print("### Whole-deployment memory (warm-idle, summed across host + workers)")
        print()
        print("| Shape | Host PSS | Summed PSS | Summed RSS | Per-worker marginal RSS |")
        print("|---|---:|---:|---:|---:|")
        if host_only_rss is not None:
            h_pss = f"{host_only_pss:.1f} MiB" if host_only_pss is not None else "-"
            print(f"| Host only | {h_pss} | {h_pss} | {host_only_rss:.1f} MiB | - |")
        for g, w, host_pss, sum_pss, sum_rss in sorted(mem_rows):
            h_pss_s = f"{host_pss:.1f} MiB" if host_pss is not None else "-"
            s_pss_s = f"{sum_pss:.1f} MiB" if sum_pss is not None else "N/A (`PR_SET_DUMPABLE=0`)"
            marginal = (
                f"{(sum_rss - host_only_rss) / (g * w):.1f} MiB"
                if host_only_rss is not None
                else "-"
            )
            print(f"| {g} x {w} | {h_pss_s} | {s_pss_s} | {sum_rss:.1f} MiB | {marginal} |")
        print()
        print(
            "> Note: Contained workers set `PR_SET_DUMPABLE = 0`, which intentionally prevents "
            "non-root same-UID processes from reading child `/proc/<pid>/smaps_rollup` (`Pss:`), "
            "while `/proc/<pid>/status` (`VmRSS:`) remains readable. Summed RSS can double-count shared pages."
        )


if __name__ == "__main__":
    main()
