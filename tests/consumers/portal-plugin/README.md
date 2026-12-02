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

Use `-PportalConventions` on both invocations to test the opt-in named service and
automatic API/worker wiring with the same published plugin, Java host, and Kotlin
host. Use a separate copied fixture and fresh locks for this variant.

## Matched digest comparison

After generating and verifying the locks, run the opt-in task against the same
staged repository and version on JDK 25. It stays outside the normal consumer
verification tasks.

```bash
./gradlew --offline -p "$fixture" \
  "-PconsumerRepository=$repository" "-PconsumerVersion=$version" \
  "-PconsumerEvidence=$evidence" portalDigestComparison
```

See the [benchmark runner](../../../benchmarks/portal-comparison/README.md)
for workload details, evidence files, and the independent self-check and
memory matrix. The memory task additionally takes `-PportalMemoryMatrix` to
generate the second isolation group in the staged artifact.

Against the historical c049 repository the actual plugin request must fail
with missing `io.mazewall:worker:0.1.0-candidate.c049dd3c`. A successful
checking-coordinate run is a publication regression check, not final-candidate
or native containment acceptance. Task6d1's controller-owned evidence records
the exact source hash, commands, publication metadata and physical end.
