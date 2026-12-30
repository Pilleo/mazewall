# Portal digest comparison

Run from a candidate checkout on Linux with JDK 25, GNU coreutils and a working
strict Portal setup.

```bash
export JAVA_HOME=/path/to/jdk-25
./benchmarks/portal-comparison/run.sh /tmp/portal-comparison-candidate
```

Use a new evidence directory. Set `MAZEWALL_BENCHMARK_OFFLINE=1` when the required
Gradle distributions and dependencies are already cached. The runner stages
publications at the candidate SHA, creates an independent locked consumer
build in the evidence directory, and runs its self-check, latency and memory
tasks. It keeps logs, publication hashes and lock checksums with the samples.
The historical integration-boundaries comparison has its own build and data.

## Latency and CPU

Three fresh JDK 25 forks compare the direct call, one-thread executor, copied
Portal input, Portal file grant and persistent loopback HTTP. All routes hash
the same arrays, with independent digest fixtures for 64 B and 4 KiB. Both
child JVMs use a 64 MiB heap and one service execution lane. The HTTP child has
ordinary JVM permissions, and the Portal child uses the strict compute worker
profile. The HTTP closed-loop run verifies one reused HTTP/1.1 connection and
the backend PID. Both child processes must exit.

- `startup.csv` records Portal resolution and readiness with a fresh artifact
  cache, executor startup, HTTP launch and readiness, and each route's first
  call in the fork. The Portal routes share one child and their first-call
  samples can share initialization effects.
- `samples.csv` records 1,000 closed-loop samples per route and input size in each
  fork after 100 warmup rounds (3,000 total samples per route/size). Routes rotate
  within rounds and fork two starts with the larger payload.
- `summary.csv` reports nearest-rank `p50_ns`, `p95_ns`, and `p99_ns` per route and
  input size for each fork.
- `wave4/wave4-summary.csv` measures Wave 3/4 routes: `Portals.isolate` copied
  `byte[]` vs dual-mode `BigBuffer` `PortalBlob` (`inline` over coalesced `writev`
  at 64 KiB, `<= 256 KiB` threshold, vs sealed `memfd` at 1 MiB; `portal_isolate_blob`
  includes `PortalBlob.fromBytes` and `close` in the timed window),
  `maxConcurrencyPerWorker = 4` multiplexing, `PortalRecyclePolicy.OneShot` (cold vs
  `standbyWorkers = 2` with 2 s inter-call pacing so standby replenishment completes),
  JDK 25 Leyden Tier A `-XX:AOTCache` cold start (training runs `PortalWorkerMain`
  with the exact materialized `--module-path` and no socket arg, exiting `1` on CLI
  usage after dumping `worker.aot`; run with OpenJDK 25 `$JAVA_HOME` to avoid GraalVM
  `jdk.internal.vm.ci` `jdk.module.addmods` mismatches), (when `portal-native-worker`
  is built) standalone GraalVM 25 native worker `Echo` directly over `PortalChannel`
  (`useEpollWait = false`, bypassing `ProcessBroker`) in persistent and
  `--isolate-per-call` modes, and (when GraalVM `native-image`, `gcc`, and
  `portal_native_pthread_entry.c` are available) end-to-end Path A
  `Portals.isolate(..., nativeImage)` + `PortalNativeWorker.run` (`path_a_sha256` at
  64 B and 4 KiB) with cold start, RTT (p50/p95/p99), `worker_pss_kib`, and
  `worker_rss_kib`.
- `summary.md` aggregates all three latency forks, Wave 3/4 rows, and the whole-deployment
  memory matrix into Markdown tables alongside the environment fingerprint.
- `offered-load.csv` records 48 scheduled arrivals per route, size, rate and
  client window at 200 or 2,000 arrivals per second. One or four client threads
  can have a call outstanding. Routes retain their original worker counts.
  The HTTP load pass uses a separate shared HTTP/1.1 pool with connections
  established as needed. The receipt includes scheduler lateness and
  timestamps for start and completion. The auditor checks that every offered
  arrival has one outcome and every cohort completed verified work.
- `cohorts.csv` reports admitted, completed, rejected, timeout and failure
  counts, observed throughput through drain, and successful p50/p95
  schedule-to-result latency for each short offered-load cohort.
- `cpu.csv` records process CPU deltas across each offered-load cohort for the
  host, Portal worker and HTTP child. It includes incidental JVM activity.
  Warm allocation is measured on the caller thread and, on the executor route,
  its worker thread. Offered-load allocation covers the submitting client
  thread. The executor-thread window would overlap across concurrent calls.

## Whole-deployment memory

Five separate JVMs sample one, two or four Portal workers in one group, and
two or four total workers split across two groups. Each phase takes three
observations with a 20 ms pause between samples and records exact timestamps.
Phases cover host-only, ready idle, after warm work, busy, held host dispatch
with a queued encoded input, decoded nested results consumed and retained, and
post-close. A separate phase populates a synthetic 256 KiB cache in each
worker and checks its PID before sampling. The one-worker case also observes replacement of its own worker
and direct, executor and HTTP baselines. Measurements avoid forcing GC. The
retained-payload column records logical bytes held by the test and is separate
from OS memory accounting.

`cache-locality.tsv` records caller-observed elapsed nanoseconds for the first
cache population and a later reuse call for each worker PID. Each phase must
cover the same workers exactly once. Compare initialization and reuse separately
and use the process memory rows to measure the cost of duplicated caches.

Process RSS, PSS and private KiB come from readable `smaps_rollup` files.
Because contained workers set `PR_SET_DUMPABLE = 0`, non-root same-UID processes
cannot read child `/proc/<pid>/smaps_rollup` (`Pss:` and private KiB stay blank);
for `rss_kib` (and `worker_rss_kib`), the harness falls back to `/proc/<pid>/status`
`VmRSS:`. Sum PSS across a host and its children only when every row in the sample
has readable `Pss:`. Summed RSS can double-count shared pages. Cgroup v2 current,
peak and events are reported by unique observed group. The launch uses inherited
groups, whose totals may include unrelated processes. An enclosing group contributes
its own row and must not be added to its descendant. Blank or absent readings
mean unavailable. The harness does not attach to contained JVMs for NMT.
