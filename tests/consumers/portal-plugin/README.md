# Published Portal plugin regression

This independent build applies the real `io.mazewall.portal.codegen` Maven
plugin marker and stable Kotlin **2.4.21**, which the published plugin also brings
onto its classpath. It generates and compiles host stubs and dedicated worker
dispatchers for Java contracts and builds Java and Kotlin capacity consumers.
MazeWall dependencies resolve exclusively from the supplied Maven repository;
there is no plugin-classpath injection, included build or source substitution.

The worker publication contains the existing bootstrap endpoint required by
the codegen dependency closure. It does not enable guest construction in the
host, a path fallback, or a broker/worker boundary change.

Run a copied fixture in an evidence directory so new buildscript/dependency
locks and outputs do not overwrite historical consumer locks. Supply these
properties to the monorepo Gradle wrapper with `-p <copied-fixture>`:

- `consumerRepository`: absolute repository containing matching platform,
  enforcer, profiler, runtime, worker, codegen and plugin marker publications.
- `consumerVersion`: the exact version of every MazeWall artifact.
- `consumerEvidence`: absolute directory for compiled outputs and `graph.json`.

Under the shared verification lock, use a finite command budget and JDK25:
first `clean verifyPublishedPlugin --write-locks`, then
`clean verifyPublishedPlugin` without lock rewriting. The task records actual
plugin/worker defining JARs and dependency hashes, requires repository-local
MazeWall artifacts, and checks generated host/worker classes. Compare both
graphs and retain the unchanged lockfiles. `verifyPublishedPlugin` only builds
and verifies the artifacts.

Run `verifyPublishedDigestWorker` in the same copied fixture with JDK 25 on
supported Linux to check the native path. It launches the packaged Java and
Kotlin hosts from fresh directories. Each host selects `portal-compute` and
the strict launch profile, resolves the verified worker bundle, warms the group,
and checks a SHA-256 response. The Java host also checks that a value beyond
the 4 KiB input limit fails before dispatch. Both hosts check that the guest
implementation is absent from the host classpath and that the acquired worker
process has physically exited after close.

## Matched digest comparison

After generating and verifying the locks, run the opt-in task against the same
staged repository and version on JDK 25. It stays outside the normal consumer
verification tasks.

```bash
./gradlew --offline -p "$fixture" \
  "-PconsumerRepository=$repository" "-PconsumerVersion=$version" \
  "-PconsumerEvidence=$evidence" portalDigestComparison
```

The task runs three fresh host JVMs with one warmed Portal worker, one
prestarted executor thread, and one loopback HTTP child per fork. It compares
a direct digest call, the in-process executor, copied Portal input, a Portal
file grant, and persistent HTTP/1.1. For 64-byte and 4 KiB payloads it warms
40 rounds and records 200 rounds per fork. Each round runs all five routes
on identical data and rotates their order. The second fork starts with 4 KiB.
Every result must match an independent SHA-256 calculation.

The direct interval covers the digest call. The executor interval includes
submission and waiting for the result. The Portal interval includes submission,
delivery, and physical invocation cleanup. The file route includes opening
the grant, duplicating it during submission, and closing it. The input file
and byte array already exist before timing. The HTTP interval includes
constructing and sending the binary request and receiving and checking the
reply on the same connection. The harness verifies a distinct HTTP child PID,
checks the client source port on each response, and waits for child exit before
publishing evidence.

The direct and executor routes share host permissions. The HTTP child uses the
JDK HTTP server on IPv4 loopback, with one request handler at a time and a
128 MiB Java heap cap. The Portal child uses the strict compute worker profile
and JVM heap ergonomics. Results describe these implementations and policies
on the measured host.

Each successful run writes `samples.csv` and `environment.txt` under
`$evidence/digest-comparison/run-*`. Use `graph.json` in the same evidence
directory for the staged artifact hashes. The CSV records allocation deltas
for the caller on each route and for the executor thread on the executor route.
Blank means the counter was unavailable or the column did not apply. Child
and Portal dispatcher allocation, cold start, and sustained offered load are
outside this comparison. The input sizes fit the copied request budget, and
the samples support descriptive warm latency comparisons on the measured
machine.

Against the historical c049 repository the actual plugin request must fail
with missing `io.mazewall:worker:0.1.0-candidate.c049dd3c`. A successful
checking-coordinate run is a publication regression check, not final-candidate
or native containment acceptance. Task6d1's controller-owned evidence records
the exact source hash, commands, publication metadata and physical end.
