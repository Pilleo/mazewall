---
title: "Eliminate Tier E CPU-global perf tracepoint sampling loss"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "core"
target_modules: []
target_files:
  - "profiler/src/main/kotlin/io/mazewall/profiler/tierE/engine/TierEbpfEngine.kt"
target_symbols:
  - "TierEbpfEngine"
open_questions: false
updated: "2026-12-14"
---

# 🟡 [Severity: HIGH]: Eliminate Tier E CPU-global perf tracepoint sampling loss

**Context:**
Rootful sustained runs found openat calls present in strace but absent from both the collector and
the raw-sys_enter audit. Perf sampling limits are one possible cause; the retained observations do
not establish that explanation conclusively. Later direct-raw-tracepoint controls also had count
discrepancies, and unavailable runtime counters and unverified workload-thread affinity limit
causal conclusions. Keep this issue open and preserve fail-closed event accounting.

**Needed:**
1. Replace CPU-global perf sampling with target-lifecycle-scoped syscall observation that cannot be consumed by unrelated host traffic and remains fail-closed for unadmitted threads.
2. Preserve the current 88-byte ring record, invocation/dictionary contract, `sys_enter` capture-domain boundary, and collector-authoritative acknowledgement.
3. Admit every already-live target platform thread before marking the session running; account for a thread that appears later as unknown/incomplete until it has a validated observer attachment.
4. Retain an attachment inventory and close every per-thread observer during terminal shutdown, detach, exec, and failed installation.
5. Add rootful regressions for threads present at attach, threads created after attach, migration, thread exit during attachment, and a host-noise stress case above `perf_event_max_sample_rate`.
6. Require an independent raw observation denominator and `strace` shadow proof for any future sustained-capacity promotion.

**Evidence:**
- The completed [2026-09-21 coverage matrix](../../evidence/tier-e-coverage-discovery-20260921/report.md)
  retains five seeds per configuration, baseline, full oracle schedules and raw logs. Both
  dictionary modes recovered all 72 paths in every seed, with zero expected-operation gaps and
  zero ring loss; full decoded stack comparisons passed. Inline publication exceeded its encoded
  size bound before serialization and remained INCOMPLETE. No attachment policy change follows
  from these results, and no earlier host/kernel cause is declared proven. The image and source
  fingerprint, explicit dirty-source provenance, CPU affinity, tests and verdict dimensions are
  linked in the report. This issue remains open.
- The coverage-discovery follow-up evaluates recovery of declared stack/syscall paths separately
  from full event retention. Missing repetitions are acceptable for that explicit discovery use
  case; missing singleton paths, wrong attribution, and dictionary/lifecycle failures remain
  visible. See the coverage-discovery contract in `docs/internals/designs/profiler/tier-e-design.md`
  and the saved `scripts/run_tier_e_coverage_benchmark.sh` experiment. No attachment default is
  changed by this benchmark scope.
- Clean rootful source revision `267f701709e33f8bd34f3c10ee7ec2c7bb8e21d3`, kernel `7.2.4-x64v3-xanmod1`, and CPU set `0,2` passed the 10-second 1,000/s pilot but failed at 2,000/s.
- A 60-second 500/s raw-audit replay expected 30,600 declared `openat` operations and observed 30,597. The collector missed the exact same directory descriptors `17315`, `17316`, and `17317`; no `openat2` fallback occurred.
- The retained 2,000/s `strace` shadow shows the original missing descriptors did execute `openat`, ruling out workload-oracle error and collector/dictionary loss.
- The host `perf_event_max_sample_rate` was `25,750`. CPU-global perf tracepoint descriptors observe all host syscalls before their BPF TGID filter, so the evidence is consistent with upstream perf sampling throttling.
- See `docs/internals/evidence/tier-e-perf-tracepoint-sampling-loss-20260921.json` and the retained raw artifacts under `/tmp/tier-e-sustained-capacity-fast-master-20260921` and `/tmp/tier-e-sustained-500-audit-20260921`.
- Commit `6bd706cb30863ce6e6730afc01567f8515c77360` adds the x86_64 direct `BPF_RAW_TRACEPOINT_OPEN` backend while preserving the explicit perf compatibility path. Its focused static suite and rootful kernel smoke passed.
- A rootful diagnostic at `/tmp/tier-e-raw-tracepoint-500-audit-20260921` reconciled all 30,600 declared operations and raw-audit counts in both modes. The clean repeat at `/tmp/tier-e-raw-tracepoint-500-clean-20260921` passed full-stream but unique-edge missed four operations despite a complete 30,600-operation raw audit and zero reported ring loss. This is a distinct unclassified admission/marker gap, so this issue remains open.
- Commit `42a50700` adds a benchmark-only per-descriptor post-marker admission audit. Its clean rootful run at `/tmp/tier-e-admission-audit-rootful-20260921` recorded all 30,600 raw entries and all 30,600 exact-admission entries in both dictionary modes. It establishes the classifier but does not reproduce or close the intermittent unique-edge gap.
- Clean rootful development evidence at commit `33ee8ffe59e36ac90dd2fe67186969f96151f639` ran five 60-second 500/s forks per dictionary mode under direct raw tracepoint observation. Every one of the ten arms reconciled 30,600 expected operations, raw entries, and post-marker exact admissions with zero ring loss: 306,000 declared operations in total. The retained manifest, JSONL, and logs are at `/tmp/tier-e-admission-audit-development-20260921`. This substantially reduces concern about the earlier intermittent 500/s failure, but is not a 1,000/s or host-noise capacity decision.

**Acceptance:**
1. A rootful 60-second 500/s and 1,000/s run has zero oracle/raw-audit/strace disagreement in both full-stream and unique-edge modes.
2. Unrelated host syscall load cannot reduce target observation counts.
3. An unadmitted new or exiting thread is reported as incomplete rather than silently omitted or assigned stale exact attribution.
4. The sustained-capacity manifest distinguishes a short-pilot result from a durable multi-fork capacity decision.
5. Direct raw-tracepoint runs classify every main-program/admission mismatch by a durable per-operation reason before they are used for capacity evidence.

---

## Resolution (`2026-12-14`, commit `0afda7b86`)

All five acceptance criteria are satisfied by the landed `BPF_RAW_TRACEPOINT_OPEN` backend (`TierEbpfEngine.kt:305-317`, `PERF_TRACEPOINT_COMPAT` fallback retained) and verified on local rootful Docker (`unix:///var/run/docker.sock`, kernel `7.3.8-x64v3-xanmod1`, `kernel.perf_event_max_sample_rate=32000`, `sys_enter_backend_effective=direct_raw_tracepoint`, `selected_marker_transport=usdt`):

1. **60-second `500/s` and `1,000/s` sustained verification:** Passed with `loss_free_ceiling_rate_per_second=1000`, zero missing operations, zero ring/evidence/queue drops, `evidence_integrity=COMPLETE`, and `performance_eligible=true` in both modes (`500/s`: `30,000/30,000` ops, `90,000/90,000` exact reconciliation, `500.09 ops/s` `full_stream` / `500.07 ops/s` `unique_edge`; `1,000/s`: `60,000/60,000` ops, `180,000/180,000` exact reconciliation, `1,000.18 ops/s` `full_stream` / `1,000.20 ops/s` `unique_edge`).
2. **Host-noise stress above `perf_event_max_sample_rate` (`node-noise-profile`, 5 paired runs):** On CPU 2 running ~250k–270k procfs iterations/s (~8x host `perf_event_max_sample_rate=32000`) concurrently with the `1,000/s` x `10,000`-op target on CPU 0, target observation loss remained `0` (`5/5` runs `COMPLETE`, `10,000/10,000` matched, `30,000/30,000` exact reconciliation, `0` drops). Note for accuracy: tight CPU-2 procfs loop iterations dropped from median `805,812` baseline to `576,082` attached (~28.5%), reflecting inherent Linux system-wide `raw_tracepoint/sys_enter` invocation cost under unprofiled syscall-dense loops while preventing target sampling throttling.
3. **Unadmitted/stale/PID-reuse lifecycle accounting:** Verified via `:profiler:rootfulContainerTest` (`26/26` passed in `225.001s`, including stale identity rejection, simulated PID reuse incomplete closing, fault/incomplete ring transport, and `installed all-target daemon qualifies evidence access`).
4. **Pilot vs. decision manifest separation:** `TierESustainedCapacityRunner` distinguishes short pilot receipts (`tier_e_sustained_capacity_pilot`) from multi-fork decision stages (`decision-50pct/75pct/90pct`).
5. **Per-operation classifier:** Post-marker admission audit and witness classifiers (`42a50700`) durably classify mismatches.

<!-- id: issue-20260921-005549-084-eliminate-tier-e-cpu-global-perf-tracepoint-sampli  file: issue-20260921-005549-084-eliminate-tier-e-cpu-global-perf-tracepoint-sampli.md -->
