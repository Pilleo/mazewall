# Published Portal plugin regression

This independent build applies the real `dev.mazewall.portal.codegen` Maven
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
  enforcer, portals-runtime, portals-worker, codegen and plugin marker publications.
- `consumerVersion`: the exact version of every MazeWall artifact.
- `consumerEvidence`: absolute directory for compiled outputs and `graph.json`.

Under the shared verification lock, use a finite command budget and JDK25:
first `clean verifyPublishedPlugin --write-locks`, then
`clean verifyPublishedPlugin` without lock rewriting. The task records actual
plugin/worker defining JARs and dependency hashes, requires repository-local
MazeWall artifacts, and checks generated host/worker classes. Compare both
graphs and retain the unchanged lockfiles. `verifyPublishedPlugin` only builds
and verifies the artifacts. The plugin, host, and worker dependency graphs must
all resolve without Profiler. The production worker JAR must exclude the
standalone diagnostics launcher.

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

## Compiled consumer upgrade check

Stage a baseline and candidate under separate Maven coordinates. In a copied
fixture resolving the baseline, run `verifyPublishedPlugin verifyPublishedDigestWorker`
with `-PportalConventions`. Preserve the two archives produced under
`$baselineEvidence/build/libs` and record their SHA-256 hashes.

- `published-portal-plugin-consumer.jar` contains the host classes and generated
  stubs plus the baseline worker bundle.
- `published-portal-plugin-consumer-portal-api.jar` contains the service contracts.

Use another fixture copy and evidence directory resolving the candidate. With
JDK 25 and the same consumer properties, add both preserved archive paths and run
the upgrade task. For a fresh candidate coordinate, first run with `--write-locks`
and retain the locks before running the command below.

```bash
./gradlew --no-configuration-cache -p "$candidateFixture" \
  "-PconsumerRepository=$candidateRepository" "-PconsumerVersion=$candidateVersion" \
  "-PconsumerEvidence=$candidateEvidence" -PportalConventions \
  "-PportalBaselineHostJar=$baselineHostJar" "-PportalBaselineApiJar=$baselineApiJar" \
  verifyPublishedPortalBinaryCompatibility
```

Only the two upgrade execution tasks should run. Verify the baseline archive
hashes again afterward. The Java consumer calls the original configuration
constructor and boxed service-ID overload. The Kotlin consumer calls the original
default-argument bridges. Both exercise generated calls, worker replies, and
worker retirement. This covers candidate host runtime linkage to old application
and generated host code against the bundled baseline worker. Run
`verifyPublishedPlugin verifyPublishedDigestWorker` separately to test the
candidate plugin and worker with fresh generated code.

## Scoped grant check

With the same named-service fixture and JDK 25, add `-PportalMemoryMatrix` and
run `verifyPublishedScopedGrant`. It exercises transfer with a matching grant
through both legacy and typed generated calls and checks pre-dispatch rejection
of wrong-root, wrong-recipient, foreign-runtime, and unscoped descriptors.

## Stateful counter check

On JDK 25, add `-PportalConventions -PportalStateful` and run
`verifyPublishedStatefulCounter` against the staged repository. Use a separate
fixture copy with its own locks. The Java counter and its Kotlin host use scalar
operations and the generated Portal bindings. The fixture checks FIFO submission
from one caller, business-error recovery, and cancellation before dispatch. It
then terminates its owned worker, checks terminal state loss and rejection of
later calls, and confirms that explicitly opening a fresh runtime starts a new
counter at zero.

## Process-boundary usage check

Use the copied fixture with `-PportalConventions -PportalUsageSafeguards`.
Generate its dependency locks with `--write-locks`, then run without lock
rewriting on JDK 25.

```bash
./gradlew -p "$fixture" \
  "-PconsumerRepository=$repository" "-PconsumerVersion=$version" \
  "-PconsumerEvidence=$evidence" -PportalConventions -PportalUsageSafeguards \
  verifyPublishedPlugin verifyPublishedUsageSafeguards
```

Both entry points run typed calls from the packaged host JAR, verify the
owned worker PID, and observe physical retirement on close. They set host
static and thread-local markers, pass an explicit correlation DTO, and mutate
its input array immediately after submit. The worker observes its own markers
and the original bytes. Follow-up calls reuse the worker and its service
instance while carrying their own authorization field.

## Opt-in Landlock audit probe

On a JDK 25 Linux deployment with an operator-configured audit collector,
create a fresh nonempty regular file outside the worker's allowed paths. Start
the [collector](../../../portals/runtime/tools/README.md) before the probe.
With the same staged consumer properties, add
`-PportalAuditFixture=/absolute/path/to/file`,
`-PportalAuditCollector=/absolute/path/to/collector.sock` and
`verifyPublishedLandlockAuditProbe`. The fixture expects the collector to run
as root. Production runtimes can select a dedicated collector account.

The host reads the file successfully and prints `FIXTURE_WORKER_PID`. The
fixture first verifies that a guest-thrown `AccessDeniedException` produces
no observed event. It then verifies that a real Landlock denial produces
worker-bound evidence even though the worker catches it and returns normally.
With `-PportalAuditOutageMarker=/absolute/path/to/new-marker`, stop the test
collector when the marker appears. The fixture checks that coverage is lost
and that required observation rejects the next call before guest execution.
Omit the collector and marker properties to verify the caught denial and
worker shutdown with observation disabled.

Run the ordinary published consumers on any supported Linux deployment. Only
this optional audit qualification uses a collector configured by the operator.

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
with missing `dev.mazewall:worker:0.1.0-candidate.c049dd3c`. A successful
checking-coordinate run is a publication regression check, not final-candidate
or native containment acceptance. Task6d1's controller-owned evidence records
the exact source hash, commands, publication metadata and physical end.
