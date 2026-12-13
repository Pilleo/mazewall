# Testing Strategy

mazewall has three intentionally separate test tiers. A green coverage number
is meaningful only when its tier is named.

## Host-safe unit quality

### Gradle resolution scanner

`./gradlew checkGradleLazyResolution` scans Kotlin and Groovy Gradle
scripts in the caller's checkout. The Kotlin/JDK lexer recognizes
the bodies of `doFirst`/`doLast`, `providers.provider`, `@TaskAction` methods,
and declared `asArguments` methods. Nested bodies retain their enclosing action
context; action/provider call arguments remain configuration-time expressions.
Immediately invoked closure arguments and immediately consumed provider bodies
are not deferred, including provider expressions inside matched grouping
parentheses. Enclosing helper calls are not treated as grouping. Comments and
literal strings cannot change brace context;
`${...}` expressions and Groovy shorthand GString interpolation remain code.

Outside those bodies, `.asPath` and `.singleFile` consumption fails with a file
and line diagnostic. Configuration-origin `.files`/`.getFiles()` consumption
also fails, including indexed `configurations["name"]` receivers;
`inputs.files(configuration)` remains lazy input registration.
The mandatory buildSrc Kotlin suite executes production
decisions against 96 retained positive and negative language fixtures, including the
multiline Spring action regression and the now-deferred actual Java consumer.
Selected eager regressions assert the complete file/line/text diagnostic inventory,
including an independent copy of the original eager consumer's line17.
Run `./gradlew -p buildSrc verificationActionsTest` when changing
the scanner; it is independent of native/kernel verification.

Source discovery is a separate contract. The scanner first enumerates CWD files
with explicit pruning for `.git`, `.gradle`, generated `build` directories and
`.worktrees`, then selects `.gradle`/`.gradle.kts` suffixes. Filename inclusion
globs must not force traversal of private/generated state. Checkout-local VCS
ignore rules exclude untracked scratch; ripgrep config, `.ignore`, global and
parent ignore rules cannot hide normal source. There are no integration, test or
source-folder exclusions for removed modules.

In a Git checkout root, its default read-only Git index augments discovery so
tracked source is checked even when ignore rules match (including a tracked
`src/.../build` source package). Read-only inventory Git children clear only the
repository-local environment names reported by Git; inherited `GIT_INDEX_FILE`
and foreign repository context cannot replace the checkout's default index.
The parent environment and all non-Git-local variables remain unchanged. Git
top-level must still match CWD, including linked worktrees with a regular `.git`
pointer file. Git optional locks are disabled. VCS/cache/worktree state is never source. Non-Git source
snapshots use the same explicit filesystem discovery. Directory enumeration
errors and source read/permission failures remain nonzero scan failures; no
cache ownership, permissions or content are repaired by the scanner.

The mandatory `GradleSourceInventoryTest` Kotlin suite exercises the production
entrypoint with real temporary Git/source files, unreadable generated directories,
unreadable real source, tracked ignored scripts under inherited alternate indexes,
linked-worktree default indexes, untracked modules and source symlinks.
Permission fixtures require an unprivileged UID and refuse
false root-user permission proof; they never change user cache directories.

Source aliases follow the coordinator's bounded-within-checkout policy. Resolution
checks link components before target access; targets and remaining path suffixes
must stay inside physical CWD and outside `.git`, `.gradle`, `.worktrees` and
conventional `build` namespaces. External, dangling, unsupported-type, unreadable
and cyclic targets fail with concrete errors. Resolution is bounded to40 distinct
link identities. Valid file aliases retain the link's Gradle language/diagnostic
path while reading its verified physical target.

Resolution consumes components in filesystem order: a reached symlink's raw
target is expanded before any later `..`, rather than lexically collapsing the
whole target lexically. Absolute targets must begin with the physical
checkout's exact component prefix; no external prefix is traversed to admit an
equivalent spelling. Dot components within that anchor are supported. A parent
component cannot erase a private/root boundary crossing, an unreadable intermediate
directory, or a non-directory traversal. The 52 real-filesystem cases include
the symlink-before-parent eager-source regression with a clean lexical decoy,
relative/dot/absolute variants and explicit boundary/permission failures.

Directory aliases visit physical `(device,inode)` identities. Repeated aliases do
not suppress real Gradle source: an active alias forces coverage of its target even
when normal local VCS ignores hide that physical directory. Supplementary alias
discovery also ignores ambient Git `core.excludesFile` rules: the child
`check-ignore` command overrides that file with `/dev/null`, retaining checkout
`.gitignore` and repository-local scratch exclusions without mutating parent
configuration or environment. Actual-entrypoint eager and unreadable-target
fixtures use owned temporary global Git configuration to protect this contract.
Normal and forced
coverage each expand a physical directory at most once; a directory-edge graph
rejects cycles even across already-visited sibling aliases. Indexed source and
links remain authoritative under the actual default Git index. Legitimate contained
aliases with only non-Gradle files pass; no project/source-folder exception is used.

Read targets are re-resolved before source IO. This is a readonly verification of
a stable checkout, not FD-relative race-proof containment against concurrent
filesystem mutation; complete parser/interprocedural and native claims remain out
of scope. Existing user links/cache ownership/content are never repaired or removed.

Inventory bounds are explicit: untracked paths named `build` are conventionally
pruned, not proven to be generated. An untracked legitimate module/source package
with that name is outside this walk; tracked source remains indexed. Local VCS
ignore rules are trusted declarations for untracked scratch, not ownership proof.
These bounds do not certify every possible untracked module layout.

This is a bounded lexical guard, not a compiler or Gradle type resolver. It does
not follow helper calls, dynamic DSL dispatch, reassignment, provider aliases
consumed later, or arbitrary configuration aliases across statements. `.files`
tracking recognizes direct `configurations` receiver chains and simple same-line
`val`/`var`/`def` bindings, not every FileCollection. Other resolution APIs are
outside this guard. Shadowed action/provider/method names require manual review.
Groovy slashy-literal admission uses the previous significant token across
newlines; division/slashy ambiguity in other contexts is not fully parsed.
Unterminated comments/strings/interpolations and unbalanced delimiters fail the
scan rather than granting an exemption. A passing scan establishes only these
source-level contracts.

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

`gradle/pitest-limits.gradle` supplies the shared default of two PIT workers.
`-Pmazewall.pitest.threads` takes precedence over compatible `-Dpitest.threads`;
selected values must be positive integers. Each PIT parent uses
`-Xms128m -Xmx512m -XX:MaxMetaspaceSize=256m`, and each minion uses
`-Xms128m -Xmx256m -XX:MaxMetaspaceSize=256m`. Both retain
`--enable-native-access=ALL-UNNAMED`. These limits do not change Gradle's JVM
budget or the native suites' fresh-process requirements.

CI runs that command through the host wrapper (not the container runner):

```bash
python3 scripts/ci_resource_probe.py --output build/reports/ci-resources/mutation.json -- \
  ./gradlew :enforcer:pitest :platform:pitest :profiler:pitest \
  --no-daemon --max-workers=1 --no-parallel \
  -Pmazewall.pitest.threads=2 -Pmazewall.test.maxParallelForks=1
```

The schema-1 receipt records `command_exit_code`, `oom_kill_delta` and
`qualification` (`pass`, `unsafe` or `unknown`), with raw memory observations.
A qualified pass requires at least 2147483648 bytes of observed headroom and zero
additional OOM kills; unknown evidence is not a pass. The wrapper preserves a
failing command's exit status and rejects unsafe or unknown memory evidence even
when PIT succeeds. CI always uploads the receipt and all three PIT report paths,
including after failure or cancellation when artifact upload can still execute.
On Linux, the wrapper acquires a child-subreaper lifetime before launch and uses
pidfds to retire its descendants, including detached single-use Gradle daemons
and workers. Retirement also drains descendants after a normal launcher exit,
before final observations/publication; cancellation preserves the actual launcher
status separately from the wrapper's signal status. Cleanup allows three seconds
before SIGKILL and one further second to reap; a cleanup failure is not success.
Unavailable ownership primitives prevent launch. This is a single-threaded CLI,
not a general-purpose in-process supervisor: it refuses pre-existing children or
custom SIGCHLD handling and restores the prior subreaper setting afterward.
Run the wrapper regression separately with
`python3 -m unittest discover -s scripts/tests -p 'test_ci_resource_probe.py' -v`.

`./gradlew -p buildSrc pitestLimitsTest --console=plain --max-workers=1` resolves
the actual shared script, root properties, and PIT plugin in an independent
three-project fixture. It checks precedence, invalid values, JVM budgets,
unrelated extension settings, and changed properties with configuration-cache
reuse. The regression also runs in mandatory `verificationActionsTest`; both
tasks declare the shared script and root properties as inputs.

PIT runs only named host unit tests and enforces line reach, mutation score, and
test strength independently. Before mutation analysis, `verifyPitestTargetInventory`
checks each production and test selector against its compiled class inventory
after the applicable exclusions. A stale selector fails the task even when
other selectors still match. Run `./gradlew -p buildSrc pitestTargetInventoryTest`
to check the inventory gate in isolation. The current floors are:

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

Root `buildLogicCheck` is the explicit complete build-tool regression gate. It uses
public GradleBuild APIs, a distinct nested build name `build-logic-verification`,
one nested worker, and no project parallelism. The bridge selects buildSrc `test`,
which depends on `verificationActionsTest`. This runs the Kotlin convention and
lifecycle tests and the Java regression driver in one nested invocation. Root
`check` requires the bridge, as do `build` and `mergeCheck` through `check`.
The nested tasks determine cache reuse and invalidate the verifier's success
marker when its inputs change.

JAR bootstrap/help/compile/assemble do not implicitly select the verifier, though
ordinary buildSrc compilation can still run. Lazy `mustRunAfter` edges put other
root/child tasks after the gate only when it is selected, without adding it to fast
paths. Workflow and buildSrc settings remain declared verifier inputs.

Build-tool regression fixtures use `$GRADLE_USER_HOME/caches/mazewall-test-kit`
as their TestKit home rather than `buildSrc/build/test-kit`. The current Gradle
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
The real two-checkout TestKit regression asserts the configured nested home and
requires the second independent Java compilation to be `FROM-CACHE` with a real
class output. Run it directly with `./gradlew -p buildSrc testKitCacheTest`.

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

`./gradlew -p buildSrc ciCachePolicyTest --console=plain --max-workers=1` runs real
owned-Git fixtures and workflow-policy mutations. These checks also run in mandatory
`verificationActionsTest`, whose inputs include the helper. The policy fixtures
retain cache-identity/save/host-container regressions and reject serialized,
skipped, unbounded or allowed-to-fail mutation lanes, missing diagnostics and
unsafe required-check joins. The typed evaluator in `scripts/ci_required_gate.py`
receives the complete Actions `needs` object over the environment. It reports
every required lane and accepts skipped Go only when both opt-in flags are
disabled. Missing, failed, cancelled and unexpected results fail closed.
Build Logic parses workflow and composite action YAML before running Gradle.
Native freshness and cache ownership have separate verification.

The marker-producing build-tool verifier declares the actual CI workflow as a
named relative-path-sensitive input, alongside `.github/ci-code-paths.yml`,
the required-gate evaluator and its diagnostic tests. An applied-registration
fixture checks that edits to each input rerun executable policy checks and an invalid edit removes
the old success marker. Ownership fixtures verify a different numeric UID rather
than assuming a system file is foreign; production ownership checks are unchanged.

The `optional-integrations`, `core-quality`, `mutation-tests`, `security-check`,
`build-logic-validation` and `go-validation` jobs run
independently on separate `ubuntu-26.04` runners. JVM checks use JDK 25, and heavy
commands run in separate checkouts. Core retains host quality,
kernel/fresh-JVM and exploitation gates; independent security retains the real
vulnerability scan. Mutation uses host Gradle without Podman
or another container-cache archive. Core, mutation and security independently filter code
changes through the same external `.github/ci-code-paths.yml` filter. It covers
source, scripts, CI workflows, Gradle declarations and properties, root/nested
`gradle.lockfile` and `settings-gradle.lockfile`, dependency verification metadata,
`gradlew`/`gradlew.bat`, wrapper JAR/properties, container definitions, and
Dependency-Check, Detekt, and SpotBugs configuration. Changes to the shared filter
also trigger these gates. Docs-only steps may skip while their jobs succeed.
The required join always runs.

Build Logic owns workflow policy validation. Its verifier and mutation fixtures
compile in the `buildSrc` verification source set, outside the classpath used
by product tasks. Policy-only edits can therefore rerun the verification
without invalidating cached product compilation. Run `./gradlew checkCiCachePolicy`
for the policy check alone or `./gradlew -p buildSrc ciCachePolicyTest` for its
regression suite.

Core invokes the root `:unitCheck` explicitly, avoiding Gradle's recursive bare
task-name selection of demo gates. Slow Gradle-backed consumer regressions are
tagged `build-logic`: `consumerHarnessTest` excludes them and
`consumerBuildLogicTest` selects them in the existing Build Logic lane. Root
`check` also requires the latter; no acceptance assertion is removed.
The consumer source set uses shared process-fixture support and the existing
locked JUnit artifacts, not the architecture suite's aggregate SDK runtime.
Its compile/test graph must not build unrelated profiler/Portal producers;
ordinary architecture tests retain their full module runtime. This avoids moving
unnecessary SDK compilation into the Build Logic lane without adding dependencies.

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

### Security snapshot trust and dependency analysis

The security workflow separates NVD updates from mandatory analysis. The default-branch-only `security-data.yml` updater runs on a schedule, by manual dispatch, or in response to a CI run entering progress. Automatic recovery checks the metadata for a compatible, trusted snapshot before setting up Gradle. It starts an update if there is no qualifying artifact uploaded within the last three and a half hours. The workflow serializes refreshes and their eligibility checks, so a queued recovery can reuse a snapshot published by the preceding run. The trigger checks the repository and CI workflow path. Both jobs check out the default-branch revision of the updater itself.

The updater seeds from a matching security-data cache entry. On a cache miss, it uses the same retained-artifact selection and integrity checks as the scanner. It starts a cold refresh if no eligible artifact exists. A selected artifact that fails integrity checks fails the job. A database older than four hours can still seed a live update, and the refreshed database must pass the four-hour gate before publication. With no fresh qualifying artifact, the scanner gives automatic recovery up to one minute to appear and waits up to five minutes total for a compatible trusted update. If a previously observed updater stops being active, the scanner checks once more for a qualifying artifact when time remains. If recovery does not supply a fresh artifact, the scanner fails and reports the latest updater run and a maintainer recovery command.

The updater forces a live NVD check with Dependency-Check 13.0.0's `validForHours=0` and 500 results per page. It rejects logs containing `Failed to process CVE-`, verifies caller ownership and the actual database, then prepares and uploads the immutable 14-day snapshot. Every refresh requires a retained artifact ID. Scheduled and manual runs also save and prove an exact cache entry. Automatic runs use GitHub's read-only cache scope and finish after verifying artifact publication. The artifact carries its compatibility key and file inventory, and publication retains the existing size, SHA-256, bounded ZIP, ownership, path, and no-overwrite protections. A completed producing attempt may remain eligible when a later unrelated job fails because its artifact was already guarded by successful update and verification.

Consumers accept only artifacts from the same repository and default branch, produced by the explicitly identified updater on `schedule`, `workflow_dispatch`, or `workflow_run`, or by legacy CI on `push`. Selection checks workflow ID, event, branch, repository/head repository, commit, completed producing attempt, artifact/run/attempt identity, scanner/OS/architecture compatibility, expiry, size, and GitHub's archive digest. PR and fork artifacts are rejected. The scanner establishes NVD freshness by restoring a trusted artifact and checking the database timestamp.

Before analysis, `verifySecuritySnapshot` opens the configured Dependency-Check 13.0.0 H2 database using the scanner's existing driver, on the same configured data directory the plugin tasks use. The verifier uses an existing-file/read-only H2 connection; it does not create or modify the database. It rejects a noncanonical connection configuration, unsafe or symlinked paths, missing/empty database, foreign ownership, incompatible schema, absent or ambiguous metadata, or zero actual CVE rows. It requires schema 5.6 and parseable `nvd.api.last.checked` and `nvd.api.last.modified` timestamps, with `lastModified <= lastChecked <= now` and `now - lastChecked <= 4 hours`. Freshness comes from the database check timestamp, not archive age or file modification time. The timestamp and database checks do not replace the updater's successful forced refresh and CVE-omission guard.

The November 15 CI consumer verified the trusted snapshot and successfully ran the then-configured root-only `dependencyCheckAnalyze`; it did not cover the SDK modules. Scan mode now configures Dependency-Check 13.0.0 `dependencyCheckAnalyze` separately for seven owners: the root project, `:platform`, `:enforcer`, `:profiler`, `:portals:runtime`, `:portals:worker`, and `:portals:codegen`. The `:portals` base project has no scan of its own. A root `dependencyCheckSdk` join requires all seven owner scan tasks; CI separately requires their report files. Each report uses production `compileClasspath` and `runtimeClasspath` inputs; demos, `:integrations`, and `:tools` are excluded even when optional integrations are enabled.

Apply Dependency-Check to child owners only in security scan mode so normal local plugin application and `dependencyCheckAnalyze` behavior remain unchanged. Run the seven scans serially with `--no-parallel --max-workers=1` and explicit task ordering. All use the same verified snapshot data directory; scan mode remains keyless and disables updates. Preserve the four-hour trusted-snapshot gate, scanner version, CVSS 7 threshold, `failOnError`, suppressions, required result, and failure/cancellation behavior. CI must separately require all seven report files in addition to the root join; the `dependencyCheckSdk` task does not itself guard report-file presence. The prior Dependency-Check Aggregate approach hit a Gradle 9.8.2 lock failure and is not the approved design.

Focused local evidence: the Python snapshot/selector suite passed seven tests in GREEN001, including malformed and out-of-range producer-attempt metadata, pre-attempt trust bounds, and fail-closed handling of genuine GitHub API errors. The real Dependency-Check/H2 verifier and keyless task-wiring contract passed in GREEN003. Policy GREEN004 passed its 625-result projection, workflow-input invalidation, and required seven-report inventory; graph-init-free GREEN004 passed. The actual security functional fixture passed in GREEN005 in 1m58s, and independent Option A review 001 found no blocker. The Aggregate candidate hit a Gradle 9.8.2 lock failure, so the accepted design changed to per-owner Analyze reports plus a root join. Root ktlint passed in lint006 after a format-only correction. At this historical checkpoint, Full002 had been intentionally stopped and Full003 and successful required CI remained pending. No actual per-owner report contents were yet qualified. The earlier `nvd-decoupling001/full001` run was interrupted at exit 137; it is distinct from the successful `nvd-recovery002/full001` local gate recorded below.

Trusted default-branch producer attempt 4 (run `41157097057`) published artifact `14176351241` with SHA-256 `48c7062ee51bdcf9304bdf03d27f0220804566ad227c175b2b0553a696acb0a0`; the database check time was `2026-11-15T19:06:34Z`. PR consumer run `43745079030`, Security Validation job `132924944835`, verified that snapshot and successfully ran the then-configured root-only `dependencyCheckAnalyze`. Its report contained only two root-project jars, so it is a successful root scan and not evidence of default SDK module coverage. Keep issue 021 open and track the module-coverage gap in issue 602. Earlier bootstrap attempts 2 and 3 failed with NVD HTTP 503; those failures had no scan result and do not negate the later successful attempt 4.

In CI run `43757655617`, artifact `14176351241` passed snapshot verification at `2026-11-15T20:23:41Z`; root and `:platform` reports passed. The job then stopped before Enforcer analysis because strict verification lacked checksums for three POMs. This is missing metadata, not a checksum mismatch or CVE verdict; Enforcer and the remaining owners did not run. Offline owner diagnostics and online manifest review found six additional missing codegen POM entries (nine total, not 26); 20 existing POM hashes remain unchanged. The approved `gradle/verification-metadata.xml` update adds SHA-256 entries for nine existing components; canonical HTTPS POM bytes match the cache. Five have published SHA-256 sidecars; four Kotlin POMs lack them, and PGP signatures were not verified. No dependencies, versions, trust flags, thresholds, or suppressions changed. Full002 was intentionally stopped with its owner retired (PID 0, exit 1, logger 0) and source/index/HEAD unchanged at `3393ff684cc9b5319a3c0d82d880c2b49721f0b1`; it is not a full-gate pass. The offline POM-resolution preflight then passed all seven owner tasks with zero failures across 31 distinct module versions. This verifies dependency metadata, not vulnerability analysis. Full003 and successful required CI remain pending; no SDK-wide result is claimed.

The `nvd-recovery002/full001` offline incremental Gradle build completed successfully in 1h 03m 02s at HEAD `7e66773e2f10131a533369009358c2ce318582cf`: 248 actionable tasks, 184 executed, 7 from cache, and 57 up-to-date. The runner retired with exit 0 and source/index/HEAD unchanged. This full local gate did not execute `dependencyCheckAnalyze`, `dependencyCheckAggregate`, or `verifySecuritySnapshot`; it is neither a live scan nor aggregate coverage qualification. It is distinct from the earlier `nvd-decoupling001/full001` run interrupted at exit 137.

The run retained three profiler socket `Function not implemented` shutdown exceptions and three suppressed directory exceptions; issue 752 and individual profiler-child retirement remain unknown. A post-build user-preferences-directory IOException was recorded without inferring an additional consequence. At the time of Full003, fresh remote CI remained pending; the later root-only consumer scan succeeded as recorded above, while the seven per-owner reports and their CI file guard remain pending. Full003 report: `.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/ci-pr567-20261115-001/nvd-decoupling001/full-proposal003/report.md` (SHA-256 `bc075a2cb59de2a26593b353b9e3bef99ab8bdb1d8f05da7e4dd90b5636e40d5`).

Current checkpoint (2026-11-16): Full003 passed on the earlier `b356c8e301da43e0114b0019f0233b767b7bfc2a` baseline; Full004 passed incrementally at `cd8a7fc2d149608bc509317be668f5a5a8a009b7`. CI run `43771830610`, Security job `132989220151`, had six owner analyses succeed before Codegen Yarn Audit failed with `YARN_PACKAGE_JSON_MISSING` and a `NoSuchFileException` naming only basename `package.json` in Yarn context. The later final-source consumer verified artifact `14184992294` against the archive digest and passed snapshot schema, positive-CVE-count, ordering, and four-hour predicates at `23:35:25Z`; exact H2 values were not emitted. Six owner analyses completed, then Codegen Yarn Audit failed at `23:36:23Z`; the Codegen report and seven-report guard were absent, so the mandatory SDK scan did not succeed. The one-run observer is removed, and its synthetic controls do not establish the full missing path or root cause.

The user explicitly approved disabling Yarn Audit for `:portals:codegen` only. This disables Yarn Audit checks for all current and future Codegen Yarn inputs; other checks remain. JVM/dependency checks and analyzers for the other owners remain required. A Codegen Dependency-Check report without Yarn Audit does not establish complete Codegen dependencies or SDK-wide coverage; do not claim a complete SDK scan while this gap remains. Keep the existing four-hour trusted-snapshot limit, thresholds, failure propagation, and all other checks unchanged. Issue 225 remains OPEN to restore maintained Codegen Yarn coverage.

Codegen scan follow-up (2026-11-16): a Dependency-Check report identifies `kotlin-reflect:2.1.21`, brought in through KotlinPoet 2.2.0, and maps it to CVE-2026-53914 using a broad CPE/CVSS match. Applicability to `kotlin-reflect` is unconfirmed; the related GHSA describes KGP versions below 2.4.20-Beta1 and a KAPT fix, not this artifact. The preferred scoped remediation is to align Codegen runtime reflection with the project Kotlin version; do not suppress the finding or claim the reflect artifact is confirmed vulnerable. See [issue 322](../../backlog/issue-20261116-002649-322-align-codegen-kotlin-reflection-runtime-with-proje.md). This does not establish complete SDK scan coverage.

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
Root `unitCheck` and `kernelCheck` select only child gates that actually exist.

`./gradlew -p buildSrc verificationActionsTest` executes the production root
convention in a real TestKit fixture with implicit/explicit grouping projects,
Java and Kotlin leaves. It checks child gate selection and executes real Java
tests, SpotBugs and typed Detekt; injected test and analyzer failures must fail.
The existing aggregate fixture separately proves configuration-cache reuse,
and native freshness fixtures remain mandatory in the same executable harness.

Automatic `runTriage` observes failed subproject **Test tasks in the current build**,
including assertion failures, worker crashes and failures before XML is written.
Its per-invocation build service receives task-completion events rather than cached
Boolean providers or old XML. The `testFailureEventsReady` ordering barrier follows
all selected Tests; the finalizer waits for that barrier's completion event before
reading the failure flag. Gradle delivers these events asynchronously, serially in
completion order. The wait is bounded to 60 seconds and interruption/timeout is a
visible error. Test exceptions and the failed build exit are preserved. Successful,
up-to-date and no-source Tests do not start the collector, even with stale failure
XML. An existing report is not automatically removed; its presence alone is not
evidence that triage ran in this invocation.

`./gradlew -p buildSrc failureTriageTest` runs just the covering executable regression
without replaying unrelated native fixtures. The mandatory `verificationActionsTest`
also runs it. It consumes the production root registration, service and collector
sources in real Gradle/TestKit builds: configuration-cache first/reused failures,
success/staleness/up-to-date controls, pre-XML and predicate failures, worker crash,
parallel successful siblings, non-Test failure, and deliberately delayed completion
delivery. Failed cases must produce actual `DiagnosticTriageRunner` JSON while
retaining the original failed Test/build. The collector's JVM snapshot remains
[self-only](../profiler/profiler-design.md#self-only-diagnostic-report-scope).

Run the dependency provisioning check on JDK 25 with:

```bash
./gradlew -p buildSrc verificationActionsTest -Pmazewall.coldFixtureDependencies=true
```

The root verification and failure-triage fixtures each start with an empty
TestKit home in their temporary project. Preparation resolves their declared
classpath and analysis inputs against the configured repositories using the
copied dependency verification metadata. The fixture controls then run with
`--offline` in those same homes. The cold mode ignores any ambient read-only
dependency cache. The standalone `failureTriageTest` supports the same option.
Ordinary runs continue to use the persistent TestKit cache.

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

`./gradlew kernelCheck` runs `integrationTest` and `integrationTestFreshJvm`.
The latter is isolated because filter installation is process-wide. It emits
coverage from only the integration execution files and verifies the combined
native-contract thresholds. These checks require the documented Linux kernel,
capabilities, and container profile.

Fresh-JVM selection is annotation-driven before Gradle forks. This prevents a
tag filter from launching a separate empty JVM for every ordinary integration
class, while retaining a process boundary for every test that needs one.
Selection includes inherited ordinary, parameterized, repeated, template and
factory methods, and nested test containers through each concrete discovery root.
Declared fresh markers without an executable selection fail with a diagnostic;
an unmatched explicit filter is not treated as successful execution.

The shared isolated-process harness cleans up after successful parent exits as
well as timeout, interruption and failure. It retains observed descendant handles,
terminates descendants before the parent and reaps with bounded waits, preserving
interruption and suppressed cleanup errors. Signals use the acquired process handle
without closing its output pipes; consumer stream owners drain and close those
pipes separately, including after timeout or interruption. A delayed-reader timeout
regression verifies retained stdout/stderr and unrelated-process survival after
physical retirement. Its process-tree observations cannot prove discovery of a
child that forks and reparents entirely between observations;
this is a cooperative test harness, not an arbitrary-process containment boundary.

## Build and evidence gates

`unitCheck` is the fast host-safe development gate. `./gradlew build` is the full
completion gate for included modules: formatting, lint/static analysis, tests,
and configured coverage thresholds. Its task graph already selects kernel and
fresh-JVM integration suites. Use `./scripts/run_local_build.sh` from the checkout
root. Standalone `--help` and `--version` requests and `--dry-run` (`-m`) at the
start of the command or immediately after `build` go directly to Gradle without
checking Docker. On a Linux host without `CAP_CHECKPOINT_RESTORE`, an executing
build runs the baseline on the host and the confined tests through the project's
rootful Docker runner. The driver validates fresh host baseline XML before starting
Docker. Both lanes must pass. An explicit Gradle `-PmazewallKernelLane` selects just that
Gradle lane. An unset lane is `ALL`; if this host cannot open `/proc/self/map_files`,
that lane fails before the confined-helper classes run. Select
owning-module integration tasks for focused iteration, or use
`./scripts/run_containerized_tests.sh kernelCheck` as the containerized test runner;
equivalent test commands are alternatives, not additional gates after a successful
full build. The container runner requires a usable configured Podman or Docker
engine. A missing runner or failed kernel test is recorded as a failed/unavailable
gate, never as passing coverage. Documentation-only changes require reference/link checks,
`git diff --check`, and backlog validation; executable or build-wiring changes
require their focused tests and final build.

After a split build, find Enforcer's baseline XML and binary results in
`enforcer/build/test-results/integrationTest` and its HTML report in
`enforcer/build/reports/tests/integrationTest`. The confined lane uses
`integrationTestConfined` under the same two parent directories. The confined
runner also retains the validated XML in its receipt.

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
