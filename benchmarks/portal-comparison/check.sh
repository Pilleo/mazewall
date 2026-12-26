#!/usr/bin/env bash
set -euo pipefail

output=$1
shopt -s nullglob
forks=("$output/latency/digest-comparison"/run-*)
cases=("$output/memory"/memory-*)
[[ ${#forks[@]} == 3 && ${#cases[@]} == 5 ]]

for run in "${forks[@]}"; do
    awk -F, '
        NR > 1 { seen[$1,$3]++; if ($4 <= 0) bad=1 }
        END { for (key in seen) { groups++; if (seen[key] != 1000) bad=1 }
            exit (bad || groups != 10 || NR != 10001) }
    ' "$run/samples.csv"
    awk -F, '
        NR > 1 {
            if ($3 != 1000 || $4 <= 0 || $5 < $4 || $6 < $5) bad=1
        }
        END { exit (bad || NR != 11) }
    ' "$run/summary.csv"
    awk -F, '
        NR > 1 {
            k=$1 "," $2 "," $3 "," $4
            if (arrivals[k,$5]++ || $7 < $6) bad=1
            byCohort[k]++
            if ($10 == "completed") {
                completed[k]++; if ($8 < $7 || $9 < $8 || $11 <= 0) bad=1
            } else if ($10 == "rejected") {
                if ($8 != "" || $9 != "") bad=1
            } else if ($10 == "timeout" || $10 == "failed" || $10 == "execution_rejected" || $10 == "not_started") {
                if ($8 < $7 || $9 < $8) bad=1
            } else bad=1
        }
        END { for (key in byCohort) { groups++; if (byCohort[key] != 48 || !completed[key]) bad=1 }
            exit (bad || groups != 40 || NR != 1921) }
    ' "$run/offered-load.csv"
    awk -F, '
        NR > 1 {
            if ($5 != 48 || $5 != $6+$8 || $6 != $7+$9+$10+$11+$12 || $7 <= 0 ||
                $13 <= 0 || $14 <= 0 || $15 <= 0 || $16 < $15) bad=1
        }
        END { exit (bad || NR != 41) }
    ' "$run/cohorts.csv"
    awk -F, 'NR > 1 && $4 <= 0 { bad=1 } END { exit (bad || NR != 9) }' "$run/startup.csv"
    awk -F= '
        { meta[$1]=$2 }
        END { exit (meta["workerRetired"] != "true" || meta["httpRetired"] != "true" ||
            meta["httpConnectionReused"] != "true" || meta["hostPid"] == meta["httpPid"] ||
            meta["hostPid"] == meta["workerPid"] || meta["httpPid"] == meta["workerPid"]) }
    ' "$run/environment.txt"
done

for run in "${cases[@]}"; do
    grep -qx 'allChildrenRetired=true' "$run/environment.txt"
    workers=$(awk -F= '$1=="workersPerGroup" { w=$2 } $1=="groups" { g=$2 } END { print w*g }' "$run/environment.txt")
    awk -F '\t' -v workers="$workers" '
        $1=="portal_warm_idle" && $6 !~ /^[1-9][0-9]*$/ { bad=1 }
        $1=="portal_warm_idle" && $5=="child" { warm++ }
        $1=="portal_worker_caches" && $5=="child" { caches++ }
        $1=="portal_closed" && $5=="child" { bad=1 }
        $1=="portal_results_retained" && $9==524288 { retained++ }
        END { exit (bad || warm != 3*workers || caches != 3*workers || !retained) }
    ' "$run/process-memory.tsv"
    awk -F '\t' -v workers="$workers" '
        NR == 1 { if ($0 != "phase\tpid\telapsedNanos") bad=1; next }
        NF != 3 || $2 !~ /^[1-9][0-9]*$/ || $3 !~ /^[1-9][0-9]*$/ { bad=1 }
        $1 == "initialize" { if (initialized[$2]++) bad=1; cold++; next }
        $1 == "reuse" { if (!initialized[$2] || reused[$2]++) bad=1; warm++; next }
        { bad=1 }
        END { exit (bad || cold != workers || warm != workers) }
    ' "$run/cache-locality.tsv"
    test -f "$run/cgroup-memory.tsv"
done

wave4="$output/wave4"
grep -qx 'allChildrenRetired=true' "$wave4/environment.txt"
awk -F, '
    NR == 1 { if (NF != 12) bad=1; next }
    {
        if (NF != 12) bad=1
        if ($12 == "ok") {
            ok[$1]++
            if ($4 + 0 <= 0) bad=1
            if ($5 != "" && ($6 + 0 < $5 + 0 || $7 + 0 < $6 + 0)) bad=1
            if ($8 != "" && ($9 + 0 < $8 + 0)) bad=1
            if ($11 !~ /^[1-9][0-9]*$/) bad=1
        }
    }
    END { exit (bad || !ok["portal_isolate_blob"] || !ok["portal_oneshot"]) }
' "$wave4/wave4-summary.csv"
printf 'PORTAL_COMPARISON_ACCOUNTING_OK\n'
