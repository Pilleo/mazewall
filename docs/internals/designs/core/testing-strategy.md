# Testing Strategy

mazewall has three intentionally separate test tiers. A green coverage number
is meaningful only when its tier is named.

## Host-safe unit quality

`./gradlew unitCheck` runs the ordinary `test` source set, selected host lint/static
analysis, the warning ratchet and CI cache-policy checks, and verifies
`build/jacoco/test.exec` plus owned unit-child files in
`build/jacoco/unit-children/*.exec`. It never selects kernel execution files.
It is the required gate for CI runners that cannot
create a seccomp listener, install Landlock, or use Podman. Unit tests model
native failures through `NativeEngine` collaborators; they do not weaken a
failure into a warning merely to make a test run.

The unit floors cover deterministic policy, compiler, and state-machine logic.
They deliberately do not claim that a real kernel transition was exercised.

The full host-only instruction floors are enforced by `unitCheck` from only
`jacocoTestReport.xml` execution data: `:enforcer` 82%, `:platform` 65%, and
`:profiler` 70%. Platform's lower bundle floor is deliberate: native bridge and
kernel-owned code are verified in `kernelCheck`, while its pure protocol and
mapper slices have separate high mutation gates below.

Coverage ownership is part of this contract. Platform-owned specifications must
run in `:platform:test`: the 2026-09-07 relocation of syscall, socket utility,
and daemon-reactor specifications raised the observed host-unit platform report
to about 69% without adding synthetic tests. The host floor is 65%, retaining
more than four percentage points of change tolerance below that result.

The host-only mutation gate adds an assertion-quality check for the deterministic
policy, protocol, and profiling slices. Run the three modules serially, with two
PIT workers and one ordinary test fork:

```bash
./gradlew :enforcer:pitest :platform:pitest :profiler:pitest \
  --max-workers=1 --no-parallel \
  -Pmazewall.pitest.threads=2 -Pmazewall.test.maxParallelForks=1
```

`mazewall.pitest-conventions` in `build-logic` supplies the shared default of two PIT workers.
`-Pmazewall.pitest.threads` takes precedence over compatible `-Dpitest.threads`;
selected values must be positive integers. Each PIT parent uses
`-Xms128m -Xmx512m -XX:MaxMetaspaceSize=256m`, and each minion uses
`-Xms128m -Xmx256m -XX:MaxMetaspaceSize=256m`. Both retain
`--enable-native-access=ALL-UNNAMED`. These limits do not change Gradle's JVM
budget or the native suites' fresh-process requirements.

PIT runs only named host unit tests and enforces line reach, mutation score, and
test strength independently. Before mutation analysis, `verifyPitestTargetInventory`
checks each production and test selector against its compiled class inventory
after the applicable exclusions. A stale selector fails the task even when
other selectors still match. The current floors are:

| Module | Line reach | Mutation score | Test strength |
| --- | ---: | ---: | ---: |
| enforcer | 89% | 61% | 76% |
| platform | 97% | 61% | 98% |
| profiler | 93% | 65% | 75% |

Raise a floor when a behavioral specification kills additional meaningful
mutants. PIT is not evidence of a seccomp or Landlock kernel transition.

`BpfSimulator` is covered by host unit contracts and the differential
kernel-vs-simulator suite, but is deliberately outside the PIT slice: control-flow
mutants can create non-terminating interpreter paths and consume the mutation-run
budget without representing a production failure. To make it mutation-testable,
the simulator would need an explicit, configurable instruction-step bound with a
distinct exhaustion result; do not add a test-only production bypass.

## Fast iteration and cache reuse

Convention plugins and build tasks live in the standalone included build `build-logic`.
Run `./gradlew -p build-logic check` when editing convention plugins or task actions.
Help, compile, assemble, and ordinary product verification runs do not implicitly
re-run `build-logic` TestKit suites.

Build-tool regression fixtures use `$GRADLE_USER_HOME/caches/mazewall-test-kit`
as their TestKit home rather than `build-logic/build/test-kit`. The current Gradle
User Home owns this path, including explicit `-g` overrides; the existing host and
dedicated container homes remain separate. Its location under `caches` lets the
existing Gradle cache archives retain nested-build dependencies, compiled scripts
and compilation outputs across disposable producer checkouts. It does not reuse
old native acceptance outcomes or remove the mandatory build-tool regression suite.
The JVM argument provider declares the relative cache layout as input and the
absolute Gradle home as internal transport. This prevents host/container cache-home
switches from invalidating the same verification task and rerunning its suite
inside the demo's bounded startup. Verification sources and classpaths remain
declared inputs; only cache-location plumbing is excluded.

Portal codegen's test JVM uses the same cache-owned TestKit layout through an
argument provider: the relative layout is input, the absolute Gradle home is
transport. Its independent fixtures explicitly enable build caching, use relative
local API-JAR paths and reproducible JAR entries. Real two-copy compilation and
bundle reuse must survive relocation; changed guest bytes must rebuild the bundle.
Cached host codegen tests are not fresh kernel attestations.

The workflow-input fixture calls the production CI-policy validator, not its full
self-test suite. The complete policy/status matrices still run once in the outer
build-logic gate. Its success marker is not a portable cached attestation.

Optional adapter verification performs one real host build, then two task-free
same-graph passes: prime post-build inputs and require literal configuration-cache
reuse. This handles generated directories observed by PlantUML without rerunning
tests or packaging merely to prove serialization. The proof log is always uploaded.

Local consumer staging keeps the ordinary main JAR filenames while publishing
under the exact candidate version. Kotlin includes relative friend-JAR paths
in its compilation cache key, so a commit-derived filename would invalidate
compilation even when the JAR bytes are unchanged. The staged project version,
Maven coordinates, and producer receipts still identify the candidate revision.

The runner-image cache uses the shared `podman-runner-v2` Containerfile identity.
An exact hit must contain a nonempty, loadable runner archive; export failures or
empty archives cannot be saved. Only the test runner is archived, not obsolete
vulnerable-demo image names. The launcher still verifies the Containerfile label.
The versioned key avoids the old empty immutable entry without deleting caches.

The ordinary enforcer unit task fingerprints its owned-child coverage agent by
bytes, not the Gradle-home path. Identical host/container artifacts therefore reuse
unit execution data; changing the bytes still invalidates it. Kernel/fresh-JVM
execution remains uncached and retains its physical-retirement assertions.

Independent copied/legacy consumers explicitly enable build-output caching; they
do not inherit the producer root's `gradle.properties`. Configuration-cache graph
reuse is not proof of compile/test-output reuse. Two-copy regressions require
ordinary compilation and host tests FROM-CACHE, changed inputs to invalidate, and
native/presentation tasks to execute on every real pass.

Compiler friend grants use typed file collections, not absolute `-Xfriend-paths`
strings. Producer dependencies and matching artifact classpaths remain explicit;
visibility is not made public. Relocated Kotlin compilation must reuse outputs,
while removing friend authority or changing an internal API must reject stale output.
The final root Boot check also retains the staging init/version context rather
than rebuilding the same producer under SNAPSHOT JAR names.

Generated invocation-state BTF normalizes compiler debug paths so disposable
checkout names do not change the profiler JAR and downstream plugin classpath.
Debug/type information remains present; a real two-checkout compiler regression
requires identical BTF/JAR bytes and changed C types to invalidate the resource.

Test-health destinations are supplied at execution time alongside invocation tokens,
not as diagnostic-only cache-key inputs. Clearing fragments, rejecting stale tokens
and classifying cached host results separately from fresh forks remain mandatory.
Relocation reuse never supplies fresh native evidence.

Portal runtime's per-class integration task filters compiled candidates to real
JUnit root classes before forking, using the existing metadata reader without
loading application classes. Inherited methods and nested containers remain
discoverable; CLI filters and caller-owned file includes remain intact. Empty
default discovery fails closed. Unresolved runtime annotations or external class
ancestry remain candidates for Jupiter rather than being silently excluded;
interface metadata can be inspected on the runtime classpath without class loading.
Provably helper-only classes
do not consume empty JVM launches, but every selected real root still gets its
own fresh JVM and native tasks remain uncached.

Dependency approvals must also be checked with isolated cold resolution: cached
parsed BOM metadata can hide missing or changed `.module` approvals. Do not disable
verification or rely on a warm configuration-only check. Cache restore logs also
matter: GitHub's `Egress is over the account limit` is an account-side transport
failure, not evidence that Gradle reexecuted warm inputs. Repository caching cannot
override that limit; retain actual tests and report cold costs instead of claiming
a warm-cache speedup. PR-ref caches cannot seed the trusted default branch.

CI computes `scripts/ci_cache_key.sh` once immediately after checkout in each
container-owning validation job (`optional-integrations` and `core-quality`).
Container Gradle restore/save keys share that immutable job output, retaining their
OS prefixes, SHA suffixes and dedicated cache layout. Large archives are saved by successful default-branch pushes after checking
cache and workspace ownership. Host caching uses the Gradle action defaults.

Core first searches its own container cache for the matching build identity, then
for any prior Core archive. It falls back to Optional Integrations only when
neither Core key matches. The fallback uses the dedicated container Gradle home.

Core PR reruns additionally restore and save only the selected container Gradle
local task-output subtree, `caches/build-cache-1`, after Podman selects the
actual engine. `run_containerized_tests.sh --print-cache-home` is a read-only,
sole-argument query with an absolute cache base; it never creates cache state or
launches a container. The narrow cache remains PR-scoped and does not include
dependency metadata, transforms, NVD data, native executions, or the trusted
default-branch container-home archive.

Confined Helper uses its own minimal JDK 25 Docker recipe. Its exact image
cache key covers the pinned Temurin digest, recipe and image helper. The helper
checks the archive digest and loaded image ID before starting the test runner.
The Gradle dependency cache stores wrapper distributions, dependency artifacts,
and resolution metadata. Its key covers the runner OS and architecture, pinned
recipe, lockfiles, catalogs, verification metadata, Gradle properties, and wrapper
inputs. A separate task-output archive keys on the actual Docker image ID and
broader build inputs. Default-branch pushes save these archives after fresh
kernel results and ownership pass verification.
Update the pinned base digest to refresh the runner.

The confined task runs with `--rerun` and Gradle task output caching disabled
for the test task itself. Its receipt records container wall time and captures the
Gradle profile when available. Use the profile's dependency, task and test timing
alongside the cache transfer and image preparation steps when comparing CI runs.

The host Core gate executes `:unitCheck` and `:verifyGradleReproducibility` in
one bounded Gradle invocation. Its configuration-cache proof primes and replays
that same graph with `--dry-run`; no task action is re-executed by the proof, and
the replay must report literal cache reuse in retained diagnostics.

Enforcer's packaged unit-test fixture tracks runtime dependencies by filename
and bytes across Gradle homes. A fresh launch still resolves the seven JARs to
their canonical paths. The three generated fixture JARs use `@Classpath` normalization.

The helper hashes current bytes and NUL-delimited relative names of Git-tracked
Gradle/Groovy/Kotlin build scripts, root/nested `gradle.properties` and
`gradle.lockfile`, the versions catalog, verification metadata, wrapper JAR/properties,
Containerfiles, CI workflow and cache-key/container-runner scripts. Untracked or
generated scripts/markers and unrelated source do not affect it. Repository-local
Git overrides are cleared only in the child, with optional index writes disabled.
Contained readable regular-file aliases are supported; external, dangling, cyclic,
special, unreadable or missing inputs and Git/hash errors fail without publishing
a digest. Computation assumes an immutable checkout, not race-proof containment.

The `core-quality`, `confined-helper-kernel`, `mutation-tests`, and `security-check`
jobs run independently on `ubuntu-26.04` runners and join into `build-test-publish`.
The typed evaluator in `scripts/ci_required_gate.py` receives the complete Actions
`needs` object over `CI_NEEDS`, requires every lane to report `success`, and fails
closed on any missing, skipped, failed, cancelled, or unexpected job. Validate
workflow YAML and the required-gate matrix locally with `ruby scripts/check_ci_workflows.rb`
and `python3 scripts/test_ci_required_gate.py`.

Shared test fixtures and mock runtimes live in dedicated subprojects
(`:test-support:containers`, `:test-support:shared`, `:test-support:native-fixtures`,
`:test-support:enforcer-fixtures`), while `consumerVerification` consumes only
`:test-support:shared` and the locked JUnit artifacts without pulling unrelated
profiler or Portal runtime classpaths.

The Security lane owns `:demos:vulnerable-web-app:unitCheck`. It runs unless
cancelled, including after a scanner failure, and retains demo JUnit, HTML and
triage output. Required CI uses these unit checks and the defensive kernel
suites. The live web demonstration and the CET exploit demo class sit outside
the required task graph. Enforcer's defensive CET integration tests continue
to exercise runtime status and policy decisions.

Build-logic validation is an independent unconditional Ubuntu26.04/JDK25 lane,
with the existing setup-gradle policy, no extra heap/worker/fork allowance and
always-uploaded diagnostics. It runs:

```bash
python3 scripts/ci_resource_probe.py --output build/reports/ci-resources/build-logic.json -- \
  ./gradlew :buildLogicCheck --configuration-cache --configuration-cache-problems=fail \
  --no-daemon --max-workers=1 --no-parallel
```

The actual executed-suite receipt must qualify with known >=2147483648-byte
headroom and zero additional OOM kills. Unknown evidence is not a pass. An unchanged
UP-TO-DATE/cached nested verifier can demonstrate reuse but is not full-workload
memory evidence. Other CI lanes compile build logic as needed without implicitly
repeating its complete regression suite. Intentional bounded fixture builds can
reuse verifier task names; global task-name counts are not duplicate-suite proof.
The consumer regressions run in a required subsequent step with the same strict
configuration-cache and one-worker/no-parallel limits. They own and verify their
child lifetimes, so they must not run beneath the resource probe's outer subreaper:
it can otherwise adopt killed descendants but defer reaping them until Gradle exits,
preventing the inner fixture from confirming retirement. The original build-logic
resource gate and reserve remain intact; consumer tests retain their former Core
budgets. Diagnostics also retain their JUnit/HTML.

Go validation is opt-in through the `enable_go_validation` workflow input or the
`ENABLE_GO_VALIDATION` repository variable. An opted-in job installs Go from the
canonical module and runs its internal bridge race tests with `GOPROXY=off`.
It also runs race tests and scans for both agentless modules with `govulncheck`
v1.9.0. The repository variable limits work to changes in either tree, the CI
workflow or the resource wrapper. Manual opt-in runs regardless of changed paths.
The paired module checks collect failures from both modules. Any bridge test,
module test, scanner, vulnerability or resource failure blocks the publication join.
The job bounds Go concurrency/memory and uses the existing
resource probe. `make unit` propagates the prepared modfile to capture-test child
commands; `make vuln` scans that same graph. No vulnerability suppressions or
report-only success fallback are configured.

The Tier E C++ agent uses explicit Gradle tasks such as
`:profiler:tierENativeBuild` and `:profiler:tierETrustworthyNativeBuild`.
Routine verification does not select these tasks. Gradle can reuse the compiled
artifacts when the native sources, build profile, and toolchain inputs match.

Explicit HotSpot native acceptance starts a fixture-owned idle container, then
supervises the actual collector with `docker exec -i`. Collector exit and joined
streams must still satisfy the existing two-second finish budget. Container-runtime
teardown is separate fixture ownership: the fixture first verifies that only its
idle process remains, then stops/removes the container and checks that it is gone.
This avoids charging Docker's post-exit runtime teardown to collector retirement;
it neither substitutes container termination for a collector join nor extends any
native or JVM deadline. The standalone comparison retains `docker run --rm` and
signals its container by identity; it does not signal a saved numeric host PID.

### Stateless dependency and CI security verification

The `security-check` CI lane runs statelessly without a mutable H2/NVD snapshot:
on pull requests `actions/dependency-review-action@v4` fails on high-severity
advisories, while every run validates workflow YAML (`scripts/check_ci_workflows.rb`),
required-gate enforcement (`scripts/test_ci_required_gate.py`), and locked
dependency/checksum metadata (`./gradlew :verifyGradleReproducibility`).

### Optional integration feedback and diagnostics

The source-bound optional gate stages the exact SDK publications once. It checks
the two independent copied applications before the remaining legacy consumer
matrix. Each application has four fixed phases:

1. `dependencies --write-locks` seeds the new coordinate without running tests or
   packaging; Koog also resolves its separate boundary-fixture dependencies.
2. One strict configuration-cache build executes the actual host/native/presentation
   tasks and produces the ordinary distributions. Native results remain uncached.
3. A `--dry-run` of that same graph primes its post-build filesystem state without
   task actions. This handles plugins such as Boot that observe class directories
   which the real build has just created.
4. A second identical `--dry-run` must restore that configuration cache, again
   without task actions. These are fixed setup/proof phases, not retries or another
   native pass.

The host harness exercises the production phase runner with real Gradle tasks
whose outputs are always forced fresh and whose real execution creates an observed
configuration input. Their counters must each contain exactly one execution, not
three, even across post-build graph priming. Historical locks and dependency approvals are checked
after every phase, and the complete mandatory JUnit inventory comes from the real
strict build. No skipped or failed test observation is accepted as a native pass.
The gate runs no application benchmark forks. The pitch-only Python driver and
its benchmark-only Kotlin entry/tasks have been removed; correctness, containment,
cancellation, transaction and physical-retirement checks remain mandatory.

Every invocation creates a unique owned
`build/reports/optional-integrations/run-*/` directory in the caller's checkout,
including when commands execute in a disposable clone. Full child command logs
and ownership/exit receipts remain there, including the initial checkout clone's
stdout/stderr and receipt if acquisition fails. Copied applications retain their JUnit
XML and HTML reports in `<application>-reports/` on success or failure.
The SDK producer and legacy module projects use the same collector in an outer
exception-safe scope, exporting their reports from the disposable checkout into
`<project-path>-reports/` (and `producer-root-reports/` for root tasks). Collection
continues for other modules when one report tree fails; every retention error
remains a blocking failure or is suppressed on the original command failure. The
final acceptance marker is printed only after this scope closes successfully.
An early
compile failure requires no invented report; retention failures are suppressed
on the original command failure. Report aliases, including intermediate source and
destination parents, are refused before traversal. Unreadable parents remain
retention errors, not evidence that reports were never created. CI always uploads these allowlisted logs, receipts and test reports,
not temporary source trees, Gradle caches, SDK archives or credential state. The
container's writable checkout bind keeps this directory visible to host artifact
collection. The workflow-policy regression rejects removal of failure-time uploads.

Both existing required check names remain: `Koog and Spring Integration Acceptance`
and `Build, Test, Security Scan & Publish`. The latter is the `build-test-publish`
join with `needs: [core-quality, mutation-tests, security-check, build-logic-validation, go-validation, optional-integrations, confined-helper-kernel]`
and `if: always()`. It evaluates the needs object and forwards the Core
container cache identity. Automatic Lockdown snapshots publish after this
required check succeeds on the default-branch push and the packaged Lockdown
consumer check passes. Preview tags use the same required check and separate
staged and remote consumer checks. Only the two publication jobs can write packages.

Superseded PR runs cancel within their PR-specific concurrency group. Push events
use unique run-ID groups and do not cancel or replace separate release runs.
Serial merge handling remains the operator's responsibility. Fresh native tests
remain uncached; parallel scheduling and cached build
inputs must not be described as reuse of old native pass results. Measure actual
hosted job overlap and durations before claiming an end-to-end speed improvement.
Hosted acceptance needs a cold and an unchanged-head warm run with independent
lane starts, qualified mutation receipts, all three real PIT reports and the same
native/adapter assertions. Compare wall time, queue/setup/cache/execute time and
total runner minutes against run `39327392885`; unknown evidence or unsafe budgets
stop rollout rather than automatically raising limits or dropping targets. Local
focused checks do not qualify the GitHub runner budget or release publication;
the latter needs a later approved default-branch run.

The completed-data repair additionally requires actual trusted-default cold
update/ownership/save/exact-membership/analysis evidence and compatible warm
restoration followed by real analysis. A later update-due observation must show a
new completed snapshot; a run inside the scanner's normal validity window does
not prove refreshed NVD data. PR-only caches cannot seed default-branch bootstrap.
Record cache size/ref/version, durations and task outcomes; eviction and external
API latency remain possible. A failed security lane and its dependent gates are
the bounded recovery unit, not a reason to replay successful native pipelines.
Retained recovery additionally needs a real cache-miss/artifact-download/validated
restore followed by update and analysis. Offline fixture round trips do not establish
GitHub artifact availability, retention or an executed vulnerability scan. Qualify
this by rerunning the security job, not successful native lanes; do not delete shared
caches to manufacture the miss. Artifacts can also expire or be deleted, and their
storage usage is separate from the build-cache quota. The historical cache-removal
cause remains unproven; recovery does not depend on assuming eviction.

Root verification follows source plugins rather than optional module paths.
Non-demo grouping projects retain lazy child `build` and `check` dependencies
without acquiring Java source sets or typed Kotlin analysis. Actual Java modules
retain tests, SpotBugs and coverage gates; Kotlin JVM modules additionally retain
`detektMain`. This includes optional Java-only Spring and Kotlin Koog leaves.
Conventional source modules retain early Java task providers because core build
scripts query sibling providers before evaluation. Plugin callbacks also admit
source-free Java starters and modules that declare custom source roots.
Convention plugins in `build-logic` (`mazewall.quality-conventions`, `mazewall.java-quality-conventions`, `mazewall.test-support-conventions`, `mazewall.pitest-conventions`, `mazewall.root-conventions`) wire each subproject explicitly without root `allprojects`/`subprojects` mutation blocks. `./gradlew -p build-logic check` exercises those conventions against Gradle TestKit fixtures.

Use the owning module's named host tests while changing a contract:

```bash
./gradlew :enforcer:test --tests '*ReviewedOperationArtifactTest*' --tests '*OwnedRuntimeTest*'
./gradlew :enforcer:checkKotlinAbi :enforcer:detektMain
```

Build and configuration caches are already enabled. Repeating the same focused
verification on unchanged inputs reuses tests and analysis: the measured 2026-10-07
warm run completed in 5s (`run-695d03175908`, tests/Detekt UP-TO-DATE). Changing the
test filter changes task inputs; do not interpret an earlier focused XML report as
complete-suite evidence. Use `--info --profile` to inspect task invalidation and
`build/reports/profile/` rather than repeatedly running a full gate to diagnose timing.

Run the full merge gate at a coherent verified checkpoint, after focused checks pass.
During iteration, run kernel verification only for changed installation/native/protocol
behavior or a new kernel contract. The full merge graph already schedules module
integration suites; adding identical tasks to the same invocation does not duplicate
their execution, but repeating the full invocation reruns externally sensitive suites.
Do not cache kernel/endpoint success as if host configuration were ordinary source input.
The root test convention applies `KernelEnvironmentFingerprint` (capturing kernel
release/sysctl knobs, LSMs, capabilities, mount/user/pid namespaces, container
sockets, and container env vars) as a task input to `integrationTest*` and
`rootfulContainerTest` tasks. They are reused locally only when that environment
fingerprint and the classpath/inputs match, and are never restored from the build
cache. Host vs container runs differ by namespace identity so container gates
cannot reuse host outcomes, and `CI=true` or `-Pmazewall.freshKernelEvidence=true`
forces fresh execution on every run.

Platform's C ABI oracle recompiles against the current host compiler and headers
whenever `:platform:test` or `:platform:verifyCAbi` requests it. The compile task
publishes the probe only after success and keeps its executable out of the build
cache. Platform tests include that executable's contents in their task inputs.
Gradle can reuse the test result when the executable and the other test inputs
match. Run `./gradlew :platform:verifyCAbi` to execute the current probe and print
its observations. Run independent Gradle invocations that share the Platform
output directory serially. Concurrent invocations need separate checkout copies.

The Build Logic Validation job runs `bash scripts/tests/c_abi_oracle_cache_test.sh`
in parallel with Core. The script
uses the real Platform tasks in a checkout copy and checks unchanged test reuse
under Configuration Cache replay, header invalidation, compiler and probe
failure, and the two Kotlin ABI test entry points.

The CET C fixture uses local up-to-date compilation reuse with source/script and
effective compiler/header/linker/environment inputs. The native library is not stored
as portable cached protection evidence. `bash scripts/tests/cet_fixture_cache_test.sh`
verifies unchanged reuse and source/header/compiler/missing-output invalidation in an
independent Gradle fixture.

## Optional global benchmarks

`.github/workflows/benchmarks.yml` is a separate `workflow_dispatch`-only workflow,
not a PR/push/scheduled trigger or a prerequisite of the seven-lane required join or
publication. It runs the existing integration-boundary harness unchanged on
Linux/JDK25. No performance threshold, comparison bot or new benchmark framework
is added. See the [operator recipe and evidence inventory](../../../../benchmarks/integration-boundaries/README.md#optional-global-benchmark-job).

The workflow stages the selected commit's real publications into a local Maven
repository, seeds a new coordinate-specific consumer lock, checks the published
closure and host controls, then freezes source/installed/publication/lock hashes
and verifies the embedded worker bundle before native execution. Historical locks,
publication identities and retained results are not rewritten. This automatic
source-bound freeze is not independent release authentication or review authority.
The existing raw validator still requires actual effects, ownership/retirement and
complete evidence; optional does not mean errors become warnings.

The existing Linux resource probe owns the bounded build/native commands and
retains argv, command status and memory/cleanup receipts. File-size-limited log
sinks prevent unbounded capture storage. Always-uploaded artifacts contain only
raw/build/validation logs, identity manifests, the generated lock, explicit
noncredential environment metadata and JSON receipts—not caches, SDK archives or
the temporary worker bundle. Hosted timing is descriptive, not a stable baseline,
production capacity, model inference timing or equivalent-isolation proof.

Host regressions execute the actual workflow freeze/check shell against temporary
Git/publication/JAR fixtures: unchanged inputs pass, a substituted publication
fails, and mismatched embedded worker bytes cannot mint a custody receipt. The
workflow file is a declared `consumerHarnessTest` input so edits rerun these tests.

## Privileged kernel quality

`./gradlew kernelCheck` runs `integrationTest`, `freshJvmTest`, and (when the
process or CI lane has `CAP_CHECKPOINT_RESTORE`) `confinedIntegrationTest`.
Physical source sets (`src/integrationTest`, `src/freshJvmTest`,
`src/confinedIntegrationTest`, `src/rootfulContainerTest`) isolate tests that
install seccomp filters or require container/capability isolation from ordinary
integration tests, without bytecode scanning. `./gradlew -p ...` or `:module:check`
runs the same physical suites with `forkEvery = 1` where process isolation is
required. For single-class iteration with `--tests`, use `:enforcer:integrationTestFocused --tests <Class>`
or `:enforcer:freshJvmTestFocused --tests <Class>` (same for `:profiler`).

## Build and evidence gates

`unitCheck` is the fast host-safe development gate. Stock `./gradlew build` is the full
completion gate for included modules: formatting, lint/static analysis, tests,
and configured coverage thresholds. `CapCheckpointRestoreValueSource` selects the
`BASELINE` lane automatically on unprivileged hosts lacking `CAP_CHECKPOINT_RESTORE`,
and `scripts/hooks/pre-commit` runs host `BASELINE` plus the rootful Docker
`CONFINED` lane when needed. Both lanes must pass before commit. An explicit
Gradle `-PmazewallKernelLane` (`ALL`, `BASELINE`, or `CONFINED`) overrides the host
probe. Select owning-module integration tasks for focused iteration, or use
`./scripts/run_containerized_tests.sh kernelCheck` as the containerized test runner;
equivalent test commands are alternatives, not additional gates after a successful
full build. The container runner requires a usable configured Podman or Docker
engine. A missing runner or failed kernel test is recorded as a failed/unavailable
gate, never as passing coverage. Documentation-only changes require reference/link checks,
`git diff --check`, and backlog validation; executable or build-wiring changes
require their focused tests and final build.

Find Enforcer's baseline XML and binary results in
`enforcer/build/test-results/integrationTest` and its HTML report in
`enforcer/build/reports/tests/integrationTest`. The confined lane uses
`enforcer/build/test-results/confinedIntegrationTest` and retains validated XML
in its runner receipt.

The runner requests an init/reaper
so observed orphan descendants are actually reaped. Without it, fresh supervised tests
can leave zombies under container PID 1 and correctly fail termination assertions.
Do not treat zombies as completed ownership or relax cleanup checks to hide that failure.
The confined runner records its final container state before removing the
stopped container by ID. The receipt retains the removal output and exit status.

`refactorFirstReport` remains optional manual architectural analysis at version
0.10.0. It analyzes committed production sources in an isolated history-preserving
snapshot and writes `build/reports/refactorFirst/refactor-first-report.html`.
Neither it nor Maven/snapshot preparation is attached to ordinary `build`, `check`,
`unitCheck` or `kernelCheck`. Verify this from `build --dry-run` when build wiring changes.

Test-health records identify module, task and fork. Cached or up-to-date task
outputs are reuse evidence, not fresh execution. Record exact task execution counts
alongside XML test counts; XML left by an earlier focused invocation cannot prove
that an aggregate command reran that suite. The latest hardening gate record is
[review-hardening-verification.md](review-hardening-verification.md).

## Combined coverage and testability debt

`jacocoCombinedReport` is informational and combines host and kernel evidence.
Default and custom reports and verifiers select the same actual Java/Kotlin
`main` class output with the same exclusions; an initially empty custom task's
class collection is not a production denominator. The executable TestKit
contract checks that the combined report contains real main classes and that
the custom verifier rejects inadequate instruction coverage.

Enforcer's existing Boot deployment scenarios collect coverage with an explicit
agent from the test task's catalogued JaCoCo configuration. The task declares
the agent input and owned child output directory, clears that directory on
execution, and passes trusted configuration directly to the test worker.
Each launch uses a unique, non-appending execution file and requires nonempty
data on successful exit. The existing bounded wait and physical reaping remain
mandatory. Only mazewall classes are instrumented: Boot loader and finished
fixture JAR/resource bytes retain their original identities. Inherited JVM
options remain stripped; ordinary launches without configured child coverage
do not add an agent. Unit reports and verifiers include the same owned child
files, while combined reports additionally select their intended kernel files.
Native bridges may be excluded from unit coverage only when a kernel contract
test owns the behavior. If a branch cannot be tested with the existing
`NativeEngine` seam, inject the required engine or transport collaborator at
the constructor boundary; do not add static native calls or test-only
production bypasses.

## Test style

Tests state an observable contract in their name and assertions. Use
parameterized transition tables for state machines and policy combinations;
include every forbidden safety combination and pairwise legal interactions.
Do not use an assertion-free loop that merely invokes every state/event pair as
"exhaustive coverage": every table row must name and assert its state,
effects, and ownership outcome.
Extract fixtures only when repeated setup hides the scenario. Shared fixtures
may depend only on platform-level test seams and must restore exactly the
state they mutate; module-specific mutable globals stay with their owning
module. Do not add tests named `*CoverageTest`: coverage is a result, not a behavior. Replace a
coverage-only probe with a behavior-level specification when its production
seam is available.

Use `@GuardProcessDescriptors` for tests that check the worker JVM's descriptor
table. Concurrent child-process probes use `@UsesProcessDescriptors` and declare
that access for the whole test, including child retirement. JUnit schedules the
probes together and keeps them out of guarded snapshots. A guarded test can
launch its own child from a separate timeout thread without taking a second lock.
