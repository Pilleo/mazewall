# Bounded integration-boundary checking harness

This separate published-artifact consumer compares equivalent ASCII conversion
on the calling thread, one prestarted dedicated JDK platform worker, one actual
`ManagedRuntime` worker, and the first-party packaged `bounded-text` Portal service.
It uses public `PreparedPortalOperation` and `PortalInvocationTiming` through
`PortalRuntime.health()`. The host reproduces the reviewed ASCII algorithm and
checks each accepted output against an independent ASCII-input oracle; it never
loads the guest implementation. An explicit negative class-loading check confirms
the guest implementation is absent from the host classpath; the published worker
bootstrap used by codegen does not expose that implementation to the host.

This is a developer checking harness, not a performance acceptance gate or an ACE
boundary proof. The accepted Task6c raw matrix uses immutable library producer
`617fc10d3aa38e50887541da31baa459d6002ef7` (P617), candidate
`0.1.0-candidate.617fc10d`. See the
[committed local acceptance](../../docs/internals/reviews/2026-10-12-integration-contract-completion.md)
for source/JAR identities, actual results and remaining release prerequisites.

## Optional global benchmark job

Use **Actions → Integration Boundary Benchmarks → Run workflow** and choose the ref to observe.
The workflow must exist on the default branch before GitHub exposes manual
dispatch. With GitHub CLI, after that prerequisite:

```bash
gh workflow run benchmarks.yml --ref master
gh run list --workflow benchmarks.yml
gh run download RUN_ID --name global-benchmarks-RUN_ID-ATTEMPT --dir ./benchmark-evidence
```

This is manual-only: no PR/push/scheduled execution, required-check dependency or
release-publication permission. It does not run the removed pitch-specific script,
Koog/Spring application measurements, live models or the separate profiler
performance matrices. There is no replacement benchmark framework or timing
threshold. Correctness, containment, cancellation and retirement tests stay in
normal required CI independently of this workflow.

The first job runs this existing four-mode ASCII harness, not every workload in
the repository. On a fresh Ubuntu26.04/JDK25 runner it:

1. Builds the selected commit with the existing two-stage Portal plugin bootstrap
   and stages real Maven publications **locally**, including the native-fixture
   interface required by the harness's manifest-selection controls. It publishes
   nothing to a registry. Native build tools (Clang/LLVM, CMake, pkg-config and SDT
   headers) are installed; missing kernel/native support fails rather than falling
   back to an unprotected mode.
2. Creates `0.1.0-benchmark.<12-character-commit>` and a new coordinate lock with
   `dependencies --write-locks`, then runs strict `check verifyPublishedClosure
   installDist`. Existing P617/thread-task3 locks and historical evidence below are
   unchanged. Host controls do not count as native measurement evidence.
3. Freezes tracked source, staged publications, the installed runtime JAR closure
   and lock SHA-256s. Before native execution it verifies the actual embedded
   worker bytes against their installed metadata and writes `custody.json`.
4. Runs one fresh JVM: `--samples 8 --size 1024 --pressure 4 --seconds 60
   --concurrency 1`. Each mode has one first-measured and eight warm-labelled
   ordinary samples; pressure observations stay separate. This is not JIT-cold,
   a statistically qualified performance study or equivalent isolation across modes.
5. Checks frozen inputs again and runs the existing
   `verifyIntegrationBoundaryEvidence` validator, including corruption controls
   and descriptive summaries. Wrong/missing effects, timeouts, uncertain retirement,
   changed bytes or unsafe/unknown resource evidence fail the optional run. Slow
   timings alone do not fail a threshold.

The build/native commands use the existing Linux resource probe for owned-descendant
retirement and argv/exit/memory receipts. Build execution is bounded to900seconds;
native execution to240seconds, leaving room for the harness's existing setup/close
limits. The job budget is30minutes. Build logs are capped at16MiB; native/validation
logs at8MiB per file while writing, not after a noisy child exits. The resource
probe and hosted-machine noise can influence observations.

Download `global-benchmarks-<run-id>-<attempt>` (14-day retention). After the command
above, `./benchmark-evidence/run-<run-id>-<attempt>/` contains `raw.log`,
`validation.log`, `build.log`, `source-revision.txt`, `source-status.txt`, explicit
kernel/CPU/JVM metadata in `environment.txt`, `source.sha256`, `artifacts.sha256`,
`consumer.lockfile`, `custody.json`, and build/native resource receipts. Upload runs
on success or failure, subject to GitHub allowing cleanup/upload after cancellation.
Caches, local Maven repositories, runtime JARs and materialized worker caches are
not uploaded. A failed run's partial log is diagnostics, never valid measurements.

These automatically captured identities establish what this checkout ran, **not**
authenticated released-byte provenance, independent policy approval, production
capacity, application/model performance or a stable cross-run regression baseline.
Keep the historical P617 acceptance and independent custody recipes below separate.

## Fast host-only checks from any checkout

The standalone `check` task now runs the existing `--selfcheck` and
`--selectioncheck` entry points. They exercise bounded local work, overload/wait
controls and manifest/health/timing selection. They do not install containment,
launch Portal workers or collect benchmark measurements.

Run from the repository root with JDK25 and the exact Maven repository for the
selected publication. A separate strict lock is retained for the already-existing
local thread-tool test publication below; it is **not** P617 or a released version.
No lock generation is needed during checking:

```bash
: "${BOUNDARY_REPOSITORY:?Set the absolute Maven repository containing this publication}"
version=0.1.0-thread-task3.c1bfd8a12b61.288b844cceb6

# Existing publication verifier requires configuration cache to be disabled.
./gradlew -p benchmarks/integration-boundaries \
  -PconsumerVersion="$version" -PconsumerRepository="$BOUNDARY_REPOSITORY" \
  verifyPublishedClosure --no-configuration-cache

# Both controls execute on each check, including configuration-cache reuse.
./gradlew -p benchmarks/integration-boundaries \
  -PconsumerVersion="$version" -PconsumerRepository="$BOUNDARY_REPOSITORY" \
  check --configuration-cache --configuration-cache-problems=fail
```

Require both `selfcheck PASS` (tab-separated in the log) and
`selectioncontrols PASS`. This checks the selected published closure and host
controls, not fresh registry installation, publication authenticity, kernel
enforcement or historical P617 measurement custody. The P617 lock and accepted
raw identities below are unchanged.

## Fresh native checking with separate custody

For a new checking run, first run `verifyPublishedClosure installDist` with the
same version/repository properties and `--no-configuration-cache`. Independently
freeze and verify the selected publication metadata/JARs, installed consumer
source/classes/JAR, strict lock and embedded worker bundle hash **before** native
execution. The raw validator's custody JSON requires `workerBundleSha256`; that
field alone authenticates neither the repository nor the rest of the freeze.

The following Linux/JDK25 recipe uses that separately verified freeze and a new
absolute output directory. It preserves the harness's existing policies, finite
limits and actual physical-end assertions; it does not run Koog/Spring adapter
calls or establish comparable isolation/performance across modes.

```bash
set -eu
: "${BOUNDARY_CUSTODY:?Set the independently verified publication/source freeze JSON}"
: "${BOUNDARY_EVIDENCE:?Set a fresh absolute output directory}"
: "${BOUNDARY_TMP:?Set an existing short absolute writable temporary directory}"
case "$BOUNDARY_EVIDENCE" in /*) ;; *) exit 1 ;; esac
case "$BOUNDARY_TMP" in /*) ;; *) exit 1 ;; esac
test -d "$BOUNDARY_TMP"
test -w "$BOUNDARY_TMP"
test -f "$BOUNDARY_CUSTODY"
root="$(pwd -P)"
lock="$(git rev-parse --path-format=absolute --git-common-dir)/mazewall/verification.lock"
mkdir -p "$(dirname "$lock")"
test ! -e "$BOUNDARY_EVIDENCE"
mkdir "$BOUNDARY_EVIDENCE"

native_status=0
(
  cd "$BOUNDARY_EVIDENCE" || exit 1
  LC_ALL=C TMPDIR="$BOUNDARY_TMP" flock -w 600 "$lock" \
    timeout --kill-after=30s 240s java -Xmx256m --enable-native-access=ALL-UNNAMED \
    -Djava.io.tmpdir="$BOUNDARY_TMP" -Dbenchmark.cache="$BOUNDARY_EVIDENCE/worker-cache" \
    -cp "$root/benchmarks/integration-boundaries/build/install/integration-boundaries/lib/*" \
    io.mazewall.benchmark.BoundariesKt \
    --samples 2 --size 22 --pressure 3 --seconds 60 --concurrency 1
) > "$BOUNDARY_EVIDENCE/raw.log" 2>&1 || native_status=$?
printf '%s\n' "$native_status" > "$BOUNDARY_EVIDENCE/native.exit"
test "$native_status" -eq 0

./gradlew verifyIntegrationBoundaryEvidence --console=plain \
  -PboundaryRaw="$BOUNDARY_EVIDENCE/raw.log" -PboundaryCustody="$BOUNDARY_CUSTODY"
```

A nonzero/timed-out command is a failed run, never accepted partial data. Retain
the exact argv, source/JAR/lock hashes, log, exit and acquired-owner end receipts;
do not reuse a previous output directory/cache. Fresh local checks at1/22/1024/65536
bytes used the separate thread-task3 publication, not P617. They do not replace
historical measurements or prove current registry installation/authenticity.
The operator owns `BOUNDARY_TMP`; for example, create a private short directory
with `mktemp -d /tmp/mwb.XXXXXXXX` and remove it only after all owned processes end.
No pre-existing harness-specific temporary directory is assumed.

## Current P617 repository, strict resolution and accepted raw evidence

Use the existing publication, not a new publication or a label derived from the
later consumer/documentation HEAD. **E** below is the operator-owned evidence root
`/home/leanid/Documents/code/java/jseccomp/.superpowers/sdd/2026-10-11-integration-contract-completion`.
The current benchmark strict lock is
[`locks/0.1.0-candidate.617fc10d.lockfile`](locks/0.1.0-candidate.617fc10d.lockfile);
keep it and historical locks unchanged, with no `--write-locks` during acceptance.
Native/build acceptance commands acquire the shared verification lock; do not wrap
an internally locking consumer task again. Read-only observation validation needs no
native lock.

```bash
cd /home/leanid/Documents/code/java/jseccomp/.worktrees/integration-contract-completion-20261011
export JAVA_HOME=/home/leanid/.sdkman/candidates/java/25.4.4+1-graal
export PATH="$JAVA_HOME/bin:$PATH"
export GRADLE_USER_HOME=/home/leanid/Documents/code/java/jseccomp/.superpowers/sdd/2026-10-09-opencode-v1-zed-continuation/gradle-hook-home
E=/home/leanid/Documents/code/java/jseccomp/.superpowers/sdd/2026-10-11-integration-contract-completion
lock=/home/leanid/Documents/code/java/jseccomp/.superpowers/sdd/2026-10-06-mazewall-integration-foundation-plan/verification.lock
version=0.1.0-candidate.617fc10d
repository="$E/task-6c-final/repository/617fc10d3aa38e50887541da31baa459d6002ef7"
accepted="$E/task-6c4/group-fix"

# Strict resolution against the existing publication; no publication or lock generation.
flock -w 600 "$lock" timeout --kill-after=30s 600s ./gradlew \
  -p benchmarks/integration-boundaries --console=plain \
  --no-configuration-cache --no-build-cache \
  -PconsumerVersion="$version" -PconsumerRepository="$repository" \
  verifyPublishedClosure installDist

# Read-only validation of the accepted logs, after verifying companion custody.
for size in 1 22 1024 65536; do
  ./gradlew verifyIntegrationBoundaryEvidence --console=plain \
    -PboundaryCustody="$accepted/publication-freeze.json" \
    -PboundaryRaw="$accepted/payload-$size.log"
done
```

`verifyPublishedClosure` requires exactly
`io.mazewall:{koog-contained-tool,service-api,denied-api,koog,runtime,enforcer,platform}`
at this version, in the supplied repository's exact Maven JAR paths; it rejects
unrelated modules, wrong versions/paths and project/source substitution. This is
the **seven-module benchmark host closure**, not the complete publication inventory.
`denied-api` contains only the `DeniedResourceService` interface, not its guest
implementation or a host fallback. P617 also actually publishes `io.mazewall:worker`
through `mavenJava` to close the published codegen/plugin dependency chain. Worker
bootstrap publication is distinct from the opaque guest implementation: the
verified worker bundle contains worker/bootstrap, profiler and guest classes,
while the host never loads the guest implementation.

Current custody and exact execution receipts are existing files under E:

- `task-6c-final/final-module-custody.json` and
  `task-6c-final/final-artifact-manifest.json`: P617 publication/source binding.
- `task-6c4/group-fix/publication-freeze.json`, `resolution-capture.json`,
  `resolution-acceptance.json` and `source-class-GAV-final-custody.json`: publication
  hashes, equal strict graphs, actual host/opaque-worker closure and fixture origin.
  `benchmark-strict-capture.argv.json` and `benchmark-strict-acceptance.argv.json`
  retain the actual build/capture CLI, including the evidence init script.
- `task-6c4/group-fix/new-consumer-source-class-JAR.json`, `payload-*.log`,
  `payload-*-actual-validator.*`, `matrix-results.json`, `descriptive-stats.json`,
  `physical-end.json` and `end-custody.json`: current exact-group-fix measurement
  origin, actual raw/validator results and acquired physical ends.
  `payload-*.argv.json` retain the actual bounded native CLI and fresh-cache paths.
- `task-6c4/group-fix/report.md` and `task-6c4/group-fix/task-6c4-review.md`:
  accepted matrix and independent scoped review; `task-8/seal.json` binds the
  committed locks, unchanged publication and later consumer/evidence checkpoint.

Verify companion publication/strict-resolution custody before accepting raw data.
The raw checker's `boundaryCustody` binds the observed bundle to the expected hash; it
does not authenticate the manifest or repository. A fresh run needs new output/cache
paths and its own source/JAR/lock/argv/log/exit/physical-end receipts. Reuse the
existing P617 publication and strict lock; Task6a's historical evidence scripts/constants
cannot establish current P617 custody. Documentation revisions do not rename the
accepted measurement source/JAR or the immutable library producer.

## Historical Task6a WIP evidence (six-module checking closure)

Task6a used the intermediate coordinate `0.1.0-task6a-wip.4eb86a85fe82dda3`
and a six-module closure, not the current seven-module consumer. Its obsolete
lockfile and machine-specific run recipe are archived in Git at `c049dd3c`:

```bash
git show c049dd3c:benchmarks/integration-boundaries/README.md
git show c049dd3c:benchmarks/integration-boundaries/locks/0.1.0-task6a-wip.4eb86a85fe82dda3.lockfile
```

Use the current P617 publication and lock for new runs. Recover the historical
recipe only with its original source/publication evidence; do not regenerate or
overwrite the old coordinate. At that historical source, the selected worker
task had no publications; P617 now has a real worker Maven publication as
described above.

Historical Task6a retained actual argv/log/exit receipts, source/JAR/embedded worker
hashes, strict-lock hashes and acquired process-end evidence beside its raw log.
Build outputs are disposable; evidence belongs in the supplied evidence directory.

The checking coordinate binds the **producer module/build input inventory**, not
the benchmark validator's source. Validator/docs revisions have a separate task-source
inventory and do not rename unchanged published modules or the native benchmark JAR.
The historical Task6a Fixround1 freezes all six WIP versioned POMs and six Gradle `.module` files, with current
equality to generated publication outputs. Refreshed strict compile/runtime resolution,
selected dependency edges/artifact hashes and the carried installed classpath are
then captured and checked unchanged through a second minimal strict acceptance.
That metadata freeze starts at fixround1: it does **not** claim unrecorded equality
at the original native smoke's start. Original source/JAR/worker/lock/physical receipts
are retained and the unchanged native executable is carried, not re-run.

`boundaryCustody` is required by the raw checker and binds the raw worker-bundle identity
to the expected bundle hash in the frozen manifest. It does not authenticate the
manifest itself or the repository. Verify companion publication/strict-resolution
custody first; the raw checker validates observations, not publication provenance.
The root Kotlin task always runs the 80 independent corruption controls and emits
the descriptive JSON summary. It reads each UTF-8 input with a 10 MB bound; ordinary
`build` runs only its self-contained harness regressions. Historical validator
commands remain reproducible from the recorded source; this migration does not
relabel accepted measurement or publication identities.
For a new producer/candidate, create a new coordinate-specific freeze and corresponding
resolution receipts before acceptance. The Task6a evidence scripts/constants refer
to this exact WIP coordinate and cannot stand in for a new producer's freeze.

## Bounds and ownership

The CLI accepts unique `--name integer` pairs: `--samples` 2–1000 (warm samples,
plus one first-measured sample), `--size` 1–65536 ASCII bytes, `--pressure` 3–64,
`--seconds` 5–600, and `--concurrency` exactly 1. Defaults are 8/1024/4/60/1.
The packaged service is a stateful singleton: it cannot establish equivalent
parallel guest work, so higher concurrency is rejected rather than misrepresented.
Unknown/duplicate/odd/noninteger/out-of-range parameters fail before native setup.
Selfchecks cover Unicode preservation, maximum input, UTF-8 rejection, CLI bounds,
actual queue overload, timed wait, budget exhaustion and joined executable work.

`--seconds` is the measured-work absolute wait/admission budget, beginning before
setup. Native open/preparation/startup each have independent finite 30-second
bounds; teardown has finite 10-second bounds. The outer command budget must leave
room for setup and cleanup; a killed outer JVM is a failed run, never valid evidence.
No accepted result is considered accounted until its body-end/physical-end
observation is checked. All owned APIs retain their required fail-closed install
and readiness checks. Every resource owner is closed on failure; original failures
retain cleanup failures as suppressed causes. Incomplete cleanup fails the run.

The JDK worker is acquired and prestarted on the trusted caller before any narrower
worker domain, retains its actual Thread owner, and is joined on teardown. No
replacement thread, lazy Landlock inheritance, caller-runs/shared-worker fallback
or replay is used. Managed drain requires public `DrainReport.Complete`; Portal
close and actual acquired `ProcessHandle.isAlive == false` are both checked.
Post-drain JDK/Managed submissions reject and Portal returns `NotStarted`.

The host explicitly installs a permanent launch-compatible Tier1 denying PTRACE,
MOUNT, UNSHARE and CHROOT with HOTSPOT_JIT executable mappings. It does not install
host Landlock or a no-exec baseline that would prevent Portal child launch. Managed
body policy adds filesystem restriction with existing JVM-classpath grants and
exec denial; the packaged child retains its reviewed required static baseline.
This is not identical security policy across modes. The workload is the same.
Environment and credential authority remain the existing operator-owned launch
contract; the harness does not read, enumerate or change environment variables.

## Raw TSV schema (version 1)

All durations/clocks are monotonic nanoseconds unless explicitly named otherwise.
Non-TSV diagnostic lines remain in the raw log (including native security messages).
No measurements are inferred from those messages.

| Record | Fields after tag |
|---|---|
| `schema` | version, clock unit, checking scope |
| `environment` | actual Java runtime version, vendor, OS, architecture, bounded options |
| `prepare` | mode, elapsed ns, **aggregate scope label** |
| `worker-artifact` | manifest artifact key, actual bundle SHA256 |
| `resources` | label, observed PID, proc VmRSS (kB), proc Threads, **host** heap-used bytes, **host** MXBean live threads |
| `sample` | mode, phase, input ID, UTF-8 bytes, input SHA256, output SHA256, submitted clock, body/mapping start, body/mapping end, result-observed clock, end-observed clock, submit-to-start ns, body/mapping ns, attribution label |
| `portal-timing` | phase, input ID, public broker queue-wait ns, public transport+worker ns, attribution label |
| `rejected` | mode, pressure phase, input ID, ASCII bytes, input SHA256, rejection form |
| `throughput` | mode, ordinary completions, batch elapsed ns, scope label |
| `accounting` | mode, offered, accepted, rejected, completed |
| `drain` | mode, elapsed ns, actual outcome (direct has no asynchronous owner) |
| `post-drain` | mode, actual rejection/non-start outcome |
| `physical-child-end` | acquired PID, actual alive Boolean (false required) |
| `physical-thread-end` | JDK, acquired thread ID, actual alive Boolean (false required) |
| `unavailable` | isolated metrics unavailable through current public APIs |
| `selfcheck` / `checking-smoke` | PASS only after actual assertions |

`first-measured` is **not** a claim of uninitialized/JIT-cold local code: selfchecks
and preload already ran. Cold bundle materialization/startup/readiness aggregates
use a fresh cache. `warm` means subsequent calls in that same JVM/session, not a
claim of steady-state optimized machine code. Retain repeated raw samples.

Submit-to-start includes host submission, queueing and dispatch; it is not isolated
queue or dispatch overhead. JDK/Managed body clocks enclose the local operation;
Portal clocks enclose host mapping plus transport/worker. Its public
`workerExecution` is a transport+worker aggregate, **not** guest-body time or a
separate IPC estimate. Binding preparation includes materialization, startup,
required native installation and readiness; no native-install split is invented.
Portal last-invocation timing is attributed only after serial ordinary completion;
it is intentionally unavailable per pressured concurrent outstanding handle.
The prepared service ID and exact interface name select one public manifest; its
exact isolation group selects one health record even when `test-denied` is present.
Missing/duplicate identities, unsupported instance mode, lost state, worker/lifecycle
PID changes, absent/stale timings and nonserial input IDs fail. Each ordinary timing
must be a newly published object after the sole outstanding request completes and
fit that request's mapping interval. Public timing has no wire request-ID field;
the join is to the harness input ID under concurrency1, not an invented wire ID.
`--selectioncheck` exercises the actual published multi-group manifest and negative
identity/freshness controls without installing native policy.

Pressure uses the same bounded inputs but holds the first asynchronous host/body
entry on an explicit test latch while filling two admission slots. The gate is
outside Portal guest code. Offered=accepted+rejected and accepted=completed are
checked; all accepted outputs are verified. The direct mode completes synchronous
offers without an admission gate/rejections. This is an admission-control fixture,
not an equivalent-completion latency distribution. Never pool pressure and ordinary
samples. The raw validator separately summarizes ordinary warm min/median/max and
ordinary **harness throughput including verification/hash/raw output**. Acceptance
requires exact schema/tag/field shapes, bounded environment options, every configured
input ID/size/phase, actual expected rejection forms/counts, honest attribution labels,
all preparation/resource/unavailable/identity/selfcheck families, successful drain
and post-drain refusal outcomes, and one-to-one phase/ID joins for ordinary Portal
timings. Broker queue plus transport/worker duration must fit its observed mapping
interval. Unknown tags/modes, duplicate timing IDs, missing families and false isolated
labels reject. Non-TSV native diagnostic lines remain retained but are not measurements.

The mutation selfcheck separately corrupts attribution, durations, outcomes, configured
workload, bundle identity, digests and clocks; removes each family and individual
preparation/resource row; duplicates/mismatches Portal timing IDs; and tests physically
live owners. Each case must reject for its expected reason while the genuine log
remains accepted. The metadata companion independently tests same-coordinate POM/module
whitespace replacements and missing files in acquired temporary copies, leaving the
real checking repository untouched. These controls require no new native smoke.

RSS/threads are process snapshots, not allocations or isolated boundary overhead.
All owners coexist in one JVM and modes run in fixed order; native state, JIT,
GC, logging, verification and proc reads influence observations. Worker snapshots
measure the actual child; their host heap/MXBean fields still describe the host.
No percent-overhead, threshold, negligible-cost or performance-ranking claim follows.

Related contracts: original R1 in the operator-owned read-only ROOT input
`integrations/2026-10-06-mazewall-integration-foundation-plan.md` (not a worktree source file),
[Portal isolation/diagnostics](../../docs/internals/designs/portal/local-service-isolation-design.md#diagnostics-and-failure-evidence),
[consumer publication patterns](../../tests/consumers/README.md),
[Task6a issue](../../docs/internals/backlog/resolved/issue-20261012-062010-859-add-bounded-equivalent-work-integration-boundary-c.md).
