# Tier E testing configuration and execution ownership

**Status (2026-09-26): Active execution is Kotlin-owned; optional node-noise
default-path qualification and Podman parity remain open.**

The operator chose a Tier E-first migration: one typed, versioned JSON
configuration and Kotlin-owned experiment and acceptance decisions. The
historical Python/Node implementations remain available in an isolated
checkout at Git revision `07dcdb22`; immutable measurement archives remain
available for explicit reproduction. Current Tier E entrypoints are Kotlin-owned,
and obsolete Tier E `.mjs`/Python copies are retired from HEAD. See the
[retirement and replay guide](tier-e-legacy-script-retirement-20260929.md).
This does not change hybrid's
opt-in experimental status, `policy_eligibility=false`, or the operator's
`REJECT_DEFAULT_PROMOTION` decision.

## Configuration contract

Profiles live under `profiler/config/tier-e/`. The initial v1 schema has
container (engine, URI, image), fixture (coverage, operation count, emission,
recovery), and measurement (fork count, two CPU selections) sections. A
profiler-local Kotlin loader rejects unknown/missing keys, invalid schema
versions, unsupported modes, invalid operation counts, and conflicting
aliases for the selected engine. A sole `CONTAINER_HOST` selects Podman,
while unrelated `DOCKER_HOST` is ignored for explicitly selected Podman;
conflicting aliases for the same engine are rejected. Explicit overrides
supersede a validated legacy environment adapter, which supersedes profile
defaults. The `:profiler:tierEResolveConfig` Gradle task and the developer
CLI `config` command use that same resolver. The short
rootful fixture writes the resolved non-secret JSON to its artifact directory.
Generic container endpoint discovery in root `sharedTest` no longer reads
`TIER_E_*` names; the profiler-local condition loads the selected profile
before passing an explicit endpoint to generic probing. Gradle forwards
the operator's endpoint for each JUnit worker invocation.

The short fixture's controller and both `run -d` requests coordinate through
one per-run flock. Kotlin closes a persistent admission state while holding
that lock before reconciling container names. A child queued behind the lock
must observe `closed` and refuse creation. A mid-wait interruption is restored
after independently attempting sentinel cleanup. An unresolved controller
retains evidence and only stops currently visible containers.

## Migration sequence and qualification (2026-09-25–26 historical snapshot)

The ownership and results below describe the migration at that time, not
current script paths or qualification of current source. For historical replay,
the [retirement guide](tier-e-legacy-script-retirement-20260929.md#approved-historical-replay-policy)
pins Node/Python commands to `07dcdb22` and later retired shell commands to
`96789e51`. Current typed experiment tooling is described under
[active ownership](#active-ownership); the installed operator deployment
workflow is in the [split-privilege guide](tier-e-split-privilege-deployment.md#installed-operator-helper).

- Short rootful JUnit fixture consumes the smoke JSON profile and exports its
  resolved configuration. Its scenario controller and declared parameters are
  now Kotlin-owned; historical shell replay remains explicit.
- The split fixture's inline Node binary negative-envelope emitter and
  coverage, normal, fault, identity, and marker verdict checks invoke Kotlin
  tooling. Its registered-host-PID probe now runs Kotlin instead of the
  operational Python probe. The Python implementation remains reproducible.
- Active short matched/live operation verification and the short matched fork
  parser/completeness gate use Kotlin. The short historical 35-arm archive
  reproduced the legacy Node rows and exit codes exactly (35/35). Active
  short matched/live/fault source-fingerprint callers use the existing Kotlin
  fingerprint, with identical digest and file inventory on the same checkout.
- The active matched, live-comparison and ring-drop fault scripts now call
  Kotlin for process scheduling, per-arm rows and aggregate summaries. The
  fork-level fault parser reproduced all ten retained native-live fault rows
  exactly, and the retained 30-arm ring-drop rows matched all historical
  columns (the later optional `native_live_publications` field is null in
  that older archive).
- The rootful Docker JUnit suite executed all eight short cases. The
  unavailable Podman endpoint skipped all eight cases with a visible reason;
  actual rootful Podman runtime parity is unverified. The controlled 72-path
  ring-drop fault and unclosed native envelope fixtures passed with Kotlin
  helpers. A later real guest PID-reuse qualification is recorded below.

## Active ownership

Benchmarks are explicit local operator runs. The operator-approved 2026-10-15
cleanup removes the hardware-specific `tier-e-rootful` benchmark job from PR CI;
ordinary host, build/security and privileged kernel correctness checks remain in
the main CI job. Local benchmark thresholds and policy-ineligible verdicts retain
their original meaning; no benchmark upload or cloud replacement is required.

Build the installed CLI with `./gradlew :profiler:installDist`. Its generated
entrypoint is `profiler/build/install/tier-e-daemon/bin/tier-e-tools`; it works
independently of the invocation directory. For example, from the repository root:

```bash
./gradlew :profiler:installDist
tools="$PWD/profiler/build/install/tier-e-daemon/bin/tier-e-tools"
"$tools" version
"$tools" fixture-run "$PWD/profiler/config/tier-e/smoke.json" "$PWD" "$PWD/build/tier-e-smoke"
"$tools" rootful-gate-profile "$PWD" "$PWD/build/tier-e-evidence" "$PWD/profiler/config/tier-e/rootful-gate.json"
"$tools" experiment-run "$PWD/profiler/config/tier-e/trustworthy.json" "$PWD" "$PWD/build/tier-e-trustworthy-benchmark"
```

Capacity and node-noise profiles use `capacity-profile` and `node-noise-profile`
with the same profile/repository/fresh-output argument order. Historical
environment selection is explicit: `trustworthy-run`, `capacity-run`,
`node-noise-run`, and `rootful-gate` take repository/output paths; `fixture-run-env`
uses the existing validated fixture environment adapter. Profile commands retain
their rejection of conflicting legacy experiment variables.

The twenty-three script-tree launchers/tests are retired. Native CMake diagnostics
remain `native-scenarios release|matched`, `native-transports`, `native-phase-gate`,
and `ring-microbenchmark decoder|mapped-drain`; their existing Kotlin arguments
and evidence boundaries are unchanged. `tier-e-checks` and `coverage-run` retain
their explicit level/repository/output arguments. Saved shell commands run from
the pinned historical checkout described in the retirement guide.

The installed CLI dispatches to the existing substantive Kotlin controllers:

- `fixture-run-env` preserves the environment-selected fixture. Real guest PID
  reuse requires a disposable Linux guest with a bounded guest-only PID limit
  and an explicit v2 hybrid registered profile; a normal host's PID controls
  remain unchanged. The Kotlin controller observed a real guest-host PID
  replacement held across collector resume and rejected it with incomplete
  lifecycle, zero resolved syscalls, and policy-ineligible terminal evidence;
  see [the Kotlin guest receipt](../../evidence/tier-e-kotlin-real-pid-reuse-20260926/README.md).
  Delayed producer-closed artifacts, explicit bounded
  incomplete coverage, live snapshots, and benchmark phases are typed fixture
  inputs. Older v2 profiles without `delayed_artifact` default it to false.
  A caller-supplied
  creation lock keeps container cleanup with that caller. Kotlin checks the
  run ID, scratch-directory ownership, lock and open-state identities before
  writing artifacts or creating containers; failure receipts mark those
  resources `EXTERNALLY_OWNED`. The legacy script is no longer the active
  controller.
- `coverage-matrix` runs the coverage scheduler.
  Skip-existing, allowed-incomplete coverage, and non-default arm timeouts are
  rejected. `:profiler:tierELongMatchedBenchmark` calls the same Kotlin
  scheduler directly and remains outside `build`/`check`.
- `negative-matrix` runs the negative fixture matrix.
  It no longer shells out to `jq`.
- `fault-matrix` runs the native fault matrix.
  Live snapshots and phase instrumentation are rejected.
- `live-matrix` runs the native comparison matrix.
  Phase instrumentation and live snapshot admission are fixture inputs. This
  does not reverse `REJECT_DEFAULT_PROMOTION`.
- `matched-matrix` runs the matched scheduler.
  Non-default timeouts, capture profiles, and attachment backends are rejected.
  Matched, fault and live matrices pin image, native agent, JAR and source
  identities before their first arm and compare binary identities afterwards;
  a durable `terminal.json` starts `INCOMPLETE` and becomes complete only after
  every required arm and post-run check succeeds. Baseline and USER_NOTIF arms
  use exact-name container cleanup on failure. Unique-edge benchmarks accept
  representative operation evidence only when the session-bound typed oracle
  reports a complete terminal, a nonzero recovered denominator, and no
  unresolved observations; ordinary fixture errors never become successful
  arms because their text resembles an expected oracle result.
- The trustworthy, rootful, capacity, and coverage experiment entrypoints
  launch Kotlin tooling. The trustworthy controller owns local Docker volume
  creation, separate bundle-build and benchmark containers, bounded artifact
  export, terminal JSONL admission, typed manifest and process-scoped perf or
  allocation evidence. Export now precedes host-side validation; only complete
  perf, allocation, manifest and source/image checks authorize exact container
  and volume retirement. A failed post-export check stops and retains them.
  Bounded one-fork rootful Docker CPU perf with 11/11 required JIT maps and
  allocation recording with an owned per-run kernel probe both completed
  with policy-ineligible terminal receipts. Large raw `perf.data` and
  allocation data remain local diagnostic artifacts, outside Git; SHA-bound
  local receipts are at [perf/allocation](../../evidence/tier-e-kotlin-perf-allocation-20260926/README.md). The
  capacity controller pins per-stage retained limits and stops at the first
  ineligible pilot; a single short Docker stage passed. Its optional node-noise
   probe now runs a separate JVM-based `/proc/self/stat` loop and must not be
   combined with historical shell-loop rates. A bounded one-pair rootful run
   correctly remained incomplete when the underlying 10,000-operation Tier E
   target missed 11 operation IDs; a no-noise control under the same 10,000-op
   schedule also missed 6. The opt-in raw-syscall and exact-admission audits
   localized one failing target to 10,000 raw entries but only 9,994 submitted
   exact admissions. A later audit-enabled, marker-bound one-pair Java noise
   diagnostic completed with 10,000/10,000 raw entries, submitted admissions,
   and matched operations; see the [sealed diagnostic](../../evidence/tier-e-kotlin-node-noise-diagnostic-20260926/README.md).
   This is not a five-pair default-path qualification: intermittent missing IDs
   remain open and no denominator or operation oracle is relaxed.
  The clean-workspace rootful gate is fail-closed and retains its runner and
  workspace when export/qualification fails. Transferring the tracked root
  `.editorconfig` eliminated apparent enforcer ktlint violations, and an owned
  UNIX socket fixture passed fresh-JVM tests. The historical raw-key-only
  version-one gate correctly rejects version-two native samples and its
  original threshold and baseline remain immutable. The operator-approved
  version-two rootful gate measures key construction and cache lookup in
  disjoint intervals, checks the exact capture/cache denominator, and bounds
  the per-sample key+lookup+logical median by 125% of each unchanged historical
  mode's total. The clean rootful Docker gate passed for both full and unique
  without changing attribution or policy eligibility; a predetermined
  15-pair Debug diagnostic comparison retained complete captures and a
  beneficial paired 95% interval in both modes. See the
  [retained v2 evidence](../../evidence/tier-e-comparable-phase-v2-20260926/README.md)
  and the [original isolation record](../../evidence/tier-e-raw-key-comparability-20260926/README.md).
  A later clean-workspace rootful gate on the final Kotlin diagnostics
  revision `d82ca4b9` completed its native and profiler checks but **failed**
  the unchanged `GetStackTrace` historical phase limit in two bounded runs
  (4,676,424 ns and 2,743,788 ns). Both retained stopped exact-name runners,
  artifact volumes, logs and `INCOMPLETE` terminals. These failed gates do not
  supersede the earlier v2 passing receipt, nor do they qualify this final
  revision. The final orchestrator handoff remains blocked; no phase threshold
  was increased or baseline replaced.
  The subsequent **clean**, committed `de268c9e` gate explicitly pinned the
  Docker runner to CPUs `0,1` through the versioned
  `profiler/config/tier-e/rootful-gate.json` profile. All 39 native CTests,
  the profiler/rootful/fresh-JVM suites and both unchanged version-two phase
  bounds passed with a complete, policy-ineligible terminal. The matched
  [source-pinned phase comparison](../../evidence/tier-e-pinned-native-comparison-20260927/README.md)
  retained 96/96 successful CTests across clean prior/current revisions using
  the **same** native agent and Java workload bytes. Unrestricted placement
  produced incomplete phase gates even for the earlier revision; explicit
  `0,1` placement completed all six predeclared pinned runs. The earlier
  failures remain preserved, not rebaselined. See the
  [clean aggregate receipt](../../evidence/tier-e-pinned-rootful-gate-20260927/README.md).
  A subsequent execution split removed the gate's forced Gradle `--rerun-tasks`
  while keeping `integrationTest`, `integrationTestFreshJvm`, and
  `rootfulContainerTest` non-cacheable as live kernel evidence. A separate
  `:profiler:tierERootfulPhaseProbe` acquires **fresh** full/unique CTest
  samples on each invocation; a content-keyed Docker native build volume
  reuses only compilation for matching source/image/compiler/JDK inputs.
  `:profiler:tierEReplayPhaseEvidence` verifies retained raw samples against
  the same historical baseline and is Gradle-incremental. Two same-binary
  native-only probes completed with different run IDs in 23 and 10 seconds;
  earlier probes on source-dirty diagnostic worktrees failed the unchanged
  timing guard. Those first two runs are diagnostics, not the later
  interleaved clean-revision comparison or a replacement for the aggregate
  gate.
  The new `tierETrustworthyExperiment` and `tierENodeNoiseExperiment` tasks
  select strict experiment JSON profiles rather than operator benchmark
  variables. Version-two profiles also pin image and workload/collector CPUs,
  and `tierECapacityExperiment` resolves its typed pilot/decision schedule from
  `profiler/config/tier-e/capacity.json`. Legacy environment-based entrypoints
  remain available for historical reproduction. The bundle's bootstrap and
  nested Gradle builds use owned project caches to avoid host-checkout locks;
  two bounded 1,000-operation typed pilots completed with an independently
  [retained cache receipt](../../evidence/tier-e-typed-capacity-20260927/README.md).
  Machine-local Docker endpoint selection remains separate. These short pilots
  do not qualify a capacity ceiling. The subsequent **clean `b8901ed7`**
  default five-pair node-noise profile correctly stopped at its first
  incomplete target: full-stream matched 10,000/10,000, unique mode missed
  five consecutive IDs, and zero complete pairs were published. The same
  source/image/agent's separate unaudited no-noise control and one-pair
  audit-enabled noisy diagnostic both completed. Those do not repair or
  attribute the intermittent default-path observation gap; see the
  [fail-closed receipts](../../evidence/tier-e-clean-node-noise-20260927/README.md).
  A later clean `3899dc9b` **five-pair AB/BA** control/noisy qualification
  preserved two source/image/agent/CPU-matched complete pairs and then
  stopped on pair 3: its no-noise control matched both modes, while the
  noisy target's later unique mode missed IDs `1777`–`1778` (29,996 kernel
  exact admissions, 29,996 ring-ready records, zero ring loss). The independent
  [instrumented three-pair audit](../../evidence/tier-e-clean-admission-audit-20260927/README.md)
  also failed on pair 3 in later unique mode. Its raw audit saw all 10,000
  target operations on CPU 1, but exact descriptor admission submitted 9,993,
  missing IDs `2904`–`2910` with zero counted admissions for those descriptors.
  The admission boundary is unresolved between raw observation and exact
  descriptor dispatch/rejection. Both series retained prior pairs, failed
  terminals and exact recovery resources. Neither establishes unique-mode
  noise overlap or qualifies default noise, and no BPF branch is blamed or
   silently bypassed.
   The separate opt-in admission audit now reports contract version 2: a
   descriptor-keyed low32 `openat` main-program checkpoint after argument
   decoding and audit-map lookup, before the existing full-width handler and
   later exact-admission counters. Its
   152-byte map value is diagnostic-only; the default uninstrumented BPF and
   full+unique 10,000-operation oracle remain unchanged. Compare counters
   **per descriptor**, since aggregate low32/handler totals also include
   unrelated opens. A source-dirty, non-noisy rootful smoke verified that the
   kernel loads this layout and both modes submit 10,000/10,000 target opens;
   it cannot upgrade the failed AB/BA or audited series or identify the gap's
   cause. The [pre-admission issue](../../backlog/resolved/issue-20260920-232238-326-diagnose-intermittent-tier-e-pre-admission-observa.md)
   tracks the next clean-source diagnostic.
   That [clean-source audit-v2 diagnostic](../../evidence/tier-e-clean-low32-ingress-20260927/README.md)
   stopped on its first noisy full-stream fork: raw audit saw all 10,000
   target events, but eight IDs were absent at the low32 checkpoint and at
   exact admission. Its separate control completed both modes. Absence at
   the checkpoint does **not** establish that the main program was never
   invoked, since argument decoding and the map lookup run first. No audited
   pair or unaudited qualification was completed; exact failure resources
   and all preflight attempts are retained.
   The next separate **opt-in version-three diagnostic** compares target-
   TGID `openat` counts from independent raw and main attachments *before*
   argument decoding and descriptor-map lookup. A shared three-slot array
   is used only when both benchmark audits are enabled. Matching target
   aggregates narrow the question to decoding/lookup but cannot assign
   unrelated target opens to individual declared descriptors. Zero-count
   descriptor samples are reported ahead of repeated ambient descriptors.
   This does not change the default BPF program, the prior 152-byte exact
   audit value, or the five-pair unaudited correctness contract.
   An initial **source-dirty** version-three smoke exposed the converse
   gap: full-stream main exact submitted 10,000 while raw audit counted
   9,993 declared IDs, missing `4021`–`4027`. Its normal operation terminal
   remained complete; paired diagnostic completeness now has an explicit
   fail-closed check. The third array slot arms both counters only after
   both programs attach and maps are configured. Previous pre-arm aggregate
   counts had unequal start windows and cannot prove per-ID dispatch.
   A separate **armed**, source-dirty no-noise probe correctly failed
   closed: raw observed all 10,000 target operations while the main early
   target aggregate was eight lower and IDs `4410`–`4417` were absent from
   both main low32 and exact admission. It retained its stopped runner and
   volume. This narrows a development hypothesis to at or before the main
   early counter; no production branch or default decision is changed.
   The separately [sealed clean version-three control/noisy
   pair](../../evidence/tier-e-clean-armed-predecode-20260927/README.md)
   completed both full+unique forks per arm with all 10,000 descriptor raw
   entries and exact submissions, equal armed early totals, and zero ring
   loss. It is one instrumented positive pair, not causal proof about the
   earlier shortfalls or a substitute for the still-incomplete five-pair
   unaudited decision.
   An additional benchmark-only **version-four** experiment is bounded to
   the selected direct-raw backend and both audits enabled: immutable
   install-time TGID, one shared arm point, and a fixed-capacity 131,072-key
   array (40 aligned bytes/key) recording declared raw/main IDs before and
   after the mutable session gate. Early read/array lookup failures are
   explicit; unrelated negative/out-of-range FDs are skipped, while a
   declared out-of-range FD fails before attachment. Host verifier loading
   and one clean source-pinned discriminator remain pending. It cannot
   identify BPF non-execution from a zero earliest count alone, and does
   not replace the default unaudited qualification.
   The first [source-dirty v4 verifier](../../evidence/tier-e-v4-verifier-eligibility-20260927/README.md)
   loaded the fixed array but stopped because the new pre-gate helper
   contaminated the older audit's initial eligibility register. The
   impossible multi-counts are an **instrumentation defect**; a red/green
   bytecode test covers the v4-only reset. Re-verification and clean
   acquisition remain pending, and the default BPF scan is unchanged.
   A second [source-dirty v4 verifier](../../evidence/tier-e-v4-post-session-guard-20260927/README.md)
   corrected exact counts but failed closed on an opt-in main post-session
   lookup that did not exclude non-`openat` events. A focused red/green
   test covers its new syscall guard; no default-path/kernel-delivery
   inference transfers from those inflated diagnostic counters.
   A third [predeclared v4 verifier](../../evidence/tier-e-v4-architecture-stop-20260927/README.md)
   stopped with three raw target IDs missing while main exact admission
   was complete. Its new 16-slot classifier filled with ambient repeated
   descriptors rather than the missing raw IDs; aggregate differences are
   retained, but per-ID gate attribution is not valid. This is an
   **architecture-review stop** for the opt-in diagnostic; the clean v4
   series was not run and the default filter/decision is unchanged.
   The reviewed v4 correction separates target/window-qualified descriptor
   rows from ambient/mixed low32 aggregates, writes the complete bounded
   ID table atomically alongside the fork output, and checks its checksum
   before the source volume is retired. A per-invocation eligibility flag
   and preserved validated FD guard later post-session counting. Instruction-
   prefix tests cover consecutive entries and failed helper/map outcomes;
   those host tests are not evidence of a new kernel-qualified result.
   A [source-dirty reviewed v4 verifier](../../evidence/tier-e-v4-reviewed-artifact-verifier-20260927/README.md)
   acquired coherent real-kernel full+unique receipts and all 10,000 ID
   rows per fork. Its host export failed because the fork row's launcher
   PID was wrongly compared with the sidecar's target JVM PID. A corrected
   verifier passed an offline replay over the exact retained files; the
   original `INCOMPLETE` terminal remains unchanged. A separately
    predeclared clean-source diagnostic is still pending, and the default
    five-pair unaudited decision remains incomplete.
    The [clean reviewed-v4 pair](../../evidence/tier-e-clean-v4-reviewed-pre-gate-20260927/README.md)
    then completed both full+unique forks per arm with complete 10,000-ID
    raw/main per-stage sidecars independently bound to workload PID, fork
    and SHA-256; every raw, exact and ring oracle matched. This remains one
    source-matched **instrumented** positive, not proof of the intermittent
    cause and not the still-incomplete five-pair unaudited gate. Unique-mode
    noise overlap was not measured.
    Version-five benchmark-only provenance hardening now snapshots the
    exact post-map-FD-substitution BPF bytes loaded for raw and main,
    reports kernel program identity separately from optional runtime
    statistics, and exports the original target-authored FD manifest.
    The complete sidecar binds that manifest and both program digests;
    host settlement verifies the exact descriptor set and recomputes
    counter totals before retiring the source volume. Raw/main emitted-
    bytecode tests model helper clobbering. Older sealed v4 files keep
    their original contract. Version-five live acquisition remains
    pending; none of these host checks upgrades default containment or
    resolves the separate native timing gate.
    The first [source-dirty version-five rootful
    verifier](../../evidence/tier-e-v5-raw-pre-admission-stop-20260928/README.md)
    stopped with raw 9,997/10,000 target IDs and main exact 10,000/10,000.
    The independently copied original FD manifest and complete 10,000-ID
    sidecar agree: `5050`–`5052` have zero raw before/after counts and one
    main before/after/exact count each. Exact loaded BPF IDs and instruction
    hashes were retained; optional kernel runtime statistics were
    unavailable. This bounds, but cannot prove, raw delivery versus the
    earliest target/arm/read path. The clean three-pair series did not start.
    After a reboot, the running XanMod kernel is `7.2.8-x64v3-xanmod1`,
    separate from the `7.2.4` failure. Both exact source tags contain a
    per-program raw-tracepoint recursion guard with a missed-invocation
    counter. The Linux UAPI places `bpf_prog_info.recursion_misses` at byte
    208; the old 208-byte info request omitted it. The opt-in reader now
    requests the full 232-byte info, retains unavailable separately from
    zero, and compares raw/main miss counters over the common arm window.
    This is an unverified hypothesis, not a causal finding: nonzero
    program-wide misses cannot identify a declared operation, while an
    available zero raw delta can exclude that guard for a failed fork.
    No BPF runtime-stats sysctl or global static key was changed. A bounded
    new-kernel clean control-only diagnostic remains subject to its own
    predeclared source/kernel/image/CPU contract and stop rule.
    The [first clean 7.2.8 control](../../evidence/tier-e-kernel-7-2-8-recursion-control-20260928/README.md)
    stopped on full stream: raw/main declared observations were
    9,957/9,958, with 43 raw-only and 42 main-only missing IDs and zero
    overlap. Program-wide raw/main recursion-miss deltas were 222/4,957;
    none can be attributed to an individual declared syscall. The run
    also exposed a sustained harness CPU-provenance error: target raw
    events were all on CPU 1 despite requesting workload CPU 0. The JVM
    inherited collector CPU 1 at startup and only its leader was moved
    afterwards. The failure remains `INCOMPLETE`; any startup-affinity
    correction changes the experimental source/CPU contract and needs a
     fresh, separately predeclared series.
     The subsequent source correction pins the opt-in audited target JVM
     *at process creation*, before any Java worker exists, and verifies
     every existing target thread's effective CPU mask via `/proc` before
     the workload gate opens. An empty, unreadable or mismatched thread
     snapshot aborts. This is a new harness/source contract; its host tests
     do not qualify the sealed `6e0d5dd6` failure, and a fresh kernel run
     still requires a versioned plan and exact identity/CPU evidence.
     The next diagnostic contract is explicitly marker-ID correlated. The
     existing native proxy publishes a unique session-bound invocation ID
     before calling `openat0`; opt-in `MZIF` records that ID with the
     target's positive directory FD without adding a per-operation syscall.
     A bounded shared raw/main BPF map counts the same task-storage ID
     before either existing FD/arm gate, with explicit armed lookup/insert
     failure counters. A second bounded artifact ties every declared FD,
     native ID, both token counts, and original pre-gate counters to the
     target-authored manifest and exact loaded BPF hashes. All IDs and
     failure counters must reconcile at host settlement before a complete
     pilot may be trusted. An absent token is only an early checkpoint
     bound, not proof of BPF non-execution or per-ID recursion suppression.
     This opt-in telemetry cannot qualify the unaudited or native timing gates.
     The first clean `42211aa6` 200-operation pilot passed all declared-ID
     native/marker/raw/main joins but stopped `INCOMPLETE` on **three armed
     zero-token target events in each program**. Early target counts were
     203/203; all 200 declared FD counters were exact. The sealed
     [pilot failure](../../evidence/tier-e-invocation-marker-join-pilot-stop-20260928/README.md)
     remains red. A new, independently tested conservation rule may
     distinguish residual ambient calls only when the complete declared
     set has one native and raw/main token and both FD stages each; any
      incomplete declared token must still fail closed.
      The subsequent opt-in source implements that conservation test both
      at the target and at independent host settlement. It requires an
      exact native-to-raw/main join for *every* declared ID, exact original
      FD stages, no unknown token-map keys or other witness failures, and
      per-program early-target surplus equal to its armed zero-token
      counter. A missing ID makes the residual unclassifiable and remains
      incomplete. The original pilot's `false` terminal cannot be replayed
      as success with the later verifier; the updated diagnostic requires
      a fresh committed source and a separately predeclared kernel pilot.
      The new source-matched 200-ID pilot passed its complete-ID token
      conservation check. The separately predeclared one-target 10,000-ID
      diagnostic stopped at its first full-stream fork: all declared IDs
      were present in native/raw/main marker and FD-stage oracles on CPU 0,
      but raw and main each had one *additional* armed openat without task
      storage and three additional zero-token openats, out of 10,004 early
      target entries. The [sealed failure](../../evidence/tier-e-invocation-witness-10k-stop-20260928/README.md)
      preserves original artifacts and retains the exact runner/volume.
      Only the zero-token residual was admitted by the source's rule;
      do not retrospectively label the missing-storage event ambient or
      infer a per-ID kernel skip from system-wide miss counters. Unique-
       edge, original five unaudited pairs and native timing remain
       unqualified.
       The next opt-in sustained comparison uses the *same* workload CPU
       startup placement and all-thread pre-gate affinity check for both
       unaudited and paired-witness modes. Each exports the entire
       target-authored original FD manifest and evaluates declared-ID
       completeness independently from diagnostic integrity; the per-fork
       qualification axis remains `UNVERIFIED`. Audit-disabled mode does
       not synthesize raw counters, and the old v5 diagnostic contract is
       still emitted only when paired audits are enabled. Independent host
       settlement checks every successful comparison fork's source-bound
       manifest, exact-ID oracle, CPU receipt and all three status axes.
       This new experiment is bounded to four serial 10,000-operation
       forks at 1,000/s (full disabled/enabled, unique disabled/enabled)
       with stop on the first incomplete fork. A fully passing comparison
       is only "not reproduced within budget"; it neither explains the
       earlier gap nor upgrades the separate default qualification.
       The first clean `7d0c8453` audit-disabled full-stream arm reached
       10,000/10,000 declared IDs with zero ring loss and startup CPU-0
       thread affinity, but host settlement failed to distinguish the
       earlier `attachment_ready` line from the final result line. The
       [sealed setup stop](../../evidence/tier-e-sustained-comparison-host-export-stop-20260928/README.md)
       is still `INCOMPLETE`; the guest exited successfully, but its
       runner and volume were retained and arms 2–4 did not run. A
       source-pinned fix needs a new plan. Offline reparsing cannot make
       that original host-failed terminal a qualified arm.
       A targeted red/green host regression reproduced the two
       `tier-e-kernel-smoke:` lines and now selects only the versioned
       final comparison report. It still requires exactly one such
       report, while historical V5 settlement remains unchanged.
       This is a new source contract; the failed `7d0c8453` terminal
       remains untouched and a fresh fixed-budget plan is required.
       The fresh `afc1ed22` [four-arm CPU-matched comparison](../../evidence/tier-e-sustained-four-arm-cpu-matched-20260928/README.md)
       completed in the fixed order on one clean source/image/agent/CPU
       contract: full-stream audits disabled/enabled, then unique-edge
       audits disabled/enabled. Each of the four target-authored manifests
       contained 10,000 unique IDs, all declared operations matched,
       all child and host source-volume terminals completed, and all
       target JVMs had effective pre-gate CPU-0 affinity. Both witnessed
       modes additionally completed all native/raw/main per-ID stages
       with zero missing storage and only three conserved target
       zero-token surplus events per program. The earlier failure remains
       `INCOMPLETE`; this result is **not reproduced within four forks**,
       not a cause or default-lane qualification. A separate operator
       decision is required before the original five-pair unaudited gate.
       The source-clean `fbbaad44` [original five-pair AB/BA attempt](../../evidence/tier-e-five-pair-unaudited-cpu-pinned-stop-20260928/README.md)
       then **stopped `INCOMPLETE` in pair 2's noisy-first unique fork**.
       Pair 1 control/noisy each completed both full and unique at
       10,000/10,000; pair 2 noisy full-stream also completed. The failing
       unique fork accounted for 9,999/10,000 and named FD 6871. Exact
       kernel admission and ring-ready were 29,998/30,000, ring loss zero.
       Workload/collector CPU placement was 0/2 on distinct physical cores;
       source/image/native identity matched every reached target, and
       startup workload affinity was verified. The independent host-noise
       marker belongs to the first full-stream fork and proves no overlap
       for the later unique loss. No second pair was published, and later
       arms were not run. The prior four-arm "not reproduced" result
       does not override this failed default-lane decision. Preserve the
       stopped runner and volume, reject promotion, and require an explicit
       supported-kernel/backend decision before a different acceptance
       attempt; historical native timing remains its own gate.
       Rebooting the *same host* to Ubuntu `7.0.0-34-generic` enabled a
       separately predeclared [exact-source kernel comparison](../../evidence/tier-e-generic-7-0-0-34-five-pair-and-phase-20260928/README.md).
       With unchanged `fbbaad44` source/fingerprint, image, Release
       agent, CPUs `0,2`/noise 3 and all original unaudited workload
       bounds, the five-pair AB/BA gate completed **5/5 pairs and
       20/20 full/unique exact 10,000-ID forks**. The attached-noise
       marker proves overlap for each noisy arm's first full-stream
       fork only. Three separate 3+3-sample native timing phase runs
       on the same source/image/kernel/CPU set passed the unchanged
       historical GetStackTrace and total bounds with one hash-bound
       Debug agent; this is not the Release correctness agent binary.
       This is a candidate **exact generic-kernel environment**, not
       evidence that a specific XanMod patch caused the previously
       retained `INCOMPLETE` terminal. Default promotion remains
       rejected with `policy_eligibility=false`; generic rootful merge
       suite, operator support decision and deferred Podman parity remain
       separate from these completed correctness and timing gates.
       The original rootful aggregate task accepts only a version-one
       `rootful-gate.json` profile and rebuilds a selected Docker tag if
       its `io.mazewall.containerfile.sha256` label differs. The pinned
       perf image used in generic correctness/timing evidence has no
       such label, so running that legacy gate would change the image
       ID and invalidate phase reuse. The opt-in version-two profile
       `profiler/config/tier-e/rootful-gate-pinned.json` instead pins
       **both** tag and exact image ID. Before any source volume is
       allocated, the gate checks the tag resolves to that ID; it
       launches all image-dependent containers by digest, never
       implicitly rebuilds, rechecks tag identity after live suites
       and requires an owned pinned-image host-export receipt. The
       version-one label/rebuild behavior is unchanged. Since gate
       tooling itself is part of the source fingerprint, this new
       revision cannot inherit the generic `fbbaad44` five-pair or
       phase timing acceptance: acquire fresh source-clean prerequisites
       under the new source before making an aggregate decision.
       The source-clean `8a0d6d32` [pinned-image prerequisite stop](../../evidence/tier-e-generic-pinned-image-phase-stop-20260928/README.md)
       completed a fresh 5/5-pair, 20/20 exact-fork unaudited AB/BA
       decision on the generic kernel and previously pinned image. Its
       **first** planned native timing run passed all six individual
       CTests and full-mode phase bounds but failed the unchanged
       unique-mode `GetStackTrace` median: 3,157,189 ns versus the
       historical 2,307,381 ns limit. Later phases and the aggregate
       v2 gate did not run. Exact runner/volume retained; prior source
       timing passes cannot be transferred across source revisions.
       No timing threshold, image, default backend or eligibility was
       silently changed to pass this stop.
       A [read-only retained-sample comparison](../../evidence/tier-e-generic-native-phase-offline-comparison-20260928/README.md)
       found higher unique `GetStackTrace`, canonical lookup, Java
       workload elapsed and publication-thread CPU timings alongside
       unchanged capture/cache counts and byte-identical native agent
       and workload. The stack phase uses elapsed time; the available
       CPU counter measures publication only. These records cannot
       distinguish preemption, host-frequency effects or other timing
       changes, and do not change the source-bound failed verdict.
       The [separately approved native timing diagnostic](tier-e-native-timing-diagnostic-20260928.md)
       uses a fixed 36-fork A/B/C source-bound experiment, with opt-in
       capture-thread CPU/elapsed clocks and recorded host telemetry.
       Its output is diagnostic only; the historical phase limit and
       stopped rootful aggregate remain intact.
       The [first diagnostic acquisition](../../evidence/tier-e-native-timing-diagnostic-first-stop-20260928/README.md)
       stopped after one successful A/full JVM: the initial parser
       counted binding-detail lines as additional capture summaries.
       Later source tests correct the parser and persist pre/post
       telemetry before parsing; the stopped 36-sample series is still
       `INCOMPLETE`, with no paired timing conclusion or automatic retry.
       A separately owned, source-matched six-fork readiness lane now
       exercises all A/B/C modes and verifies clock, cgroup, toolchain,
       parser, sample hash and complete host export contracts. Only a
       verified `READINESS_COMPLETE` receipt may admit another fixed
       36-fork diagnostic; neither lane qualifies the historical gate.
       The [new-source readiness and stopped-series receipt](../../evidence/tier-e-native-timing-readiness-and-series-stop-20260929/README.md)
       completed all six readiness modes, then halted the fixed
       series after fork 34. An independently sampled capture-thread
       CPU sum crossed elapsed by 7,711 ns despite 514 valid reads and
       zero cgroup throttling. The non-qualifying controller had
       incorrectly required `cpu <= elapsed`; later-source tests now
       preserve both positive clocks without that invalid ordering.
       Forks 35–36 were not run, and the stopped series remains
       `INCOMPLETE` with no timing-acceptance or cause verdict.
       A later, separately approved `1678f33d` [readiness and complete
       diagnostic](../../evidence/tier-e-native-timing-complete-20260929/README.md)
       ran all six readiness and 36 fixed comparison forks with
       byte-matched native/host exports, exact source/image/CPU
       continuity and zero cgroup throttling. Original A and disabled
       diagnostic B had similar bounded phase medians; enabled C
       materially altered the phase wall clock. Individual capture
       wait evidence is mixed, so this does not explain the earlier
        timing stop or replace exact-source three-run phase acceptance,
        the pinned rootful aggregate, or default promotion.
        The next source-frozen `2a886864` [acceptance
        attempt](../../evidence/tier-e-2a886864-native-identity-stop-20260929/README.md)
        stopped after its first native phase, which itself passed all
        unchanged version-two bounds. Its Gradle Debug package full
        SHA differed from the diagnostic-built SHA fixed before the
        plan; their executable `.text` matched, but their source/build
        Debug path provenance differed. The enclosing source-bound
        decision is `INCOMPLETE`; two further phases, fresh five-pair
        correctness and the pinned rootful aggregate were not run.
         Source or build identity cannot be revised after measuring to
         convert this stopped plan into an acceptance pass.
         A later package-first [exact-source candidate](../../evidence/tier-e-package-first-07dcdb22-complete-20260929/README.md)
         prepared and sealed both Gradle Debug and Release package
         hashes before acquisition on frozen clean `07dcdb22`, Ubuntu
         `7.0.0-34-generic`, exact rootful image and CPU `0,2`.
         Three independent unchanged v2 native phases (18 fresh
         samples), five AB/BA exact 10,000-operation pairs (20 forks),
         and one v2 pinned-image rootful aggregate with the
         *preselected phase-1 receipt* all completed. The aggregate
         ran 45 native CTests and 18 fresh-JVM integration tests with
         no failure or skip and verified pinned-image/source/binary
         host export. This establishes a **candidate exact supported
         environment only**: every older `INCOMPLETE` terminal remains
         unchanged, XanMod's different kernel/config gap has no
         causal explanation, noisy unique-fork overlap is not proven,
         and `policy_eligibility=false`/`REJECT_DEFAULT_PROMOTION`
         await a separate operator support decision.
   Podman parity remains operator-deferred and unverified.
  The post-capacity clean `b8901ed7` gate's first run timed out one
  four-thread JVM test under a whole-container two-CPU limit; an identical
  retry passed the JVM suites but failed both native `GetStackTrace` phase
  bounds. Measuring phase first while pinning only the CTest child still
  produced an `INCOMPLETE` timing result. All three failures and their
  recovery receipts remain retained. The [subsequent clean
  `ae38c8ab` gate](../../evidence/tier-e-separated-phase-gate-20260927/README.md)
  separated acquisition from JVM testing: a fresh, isolated six-sample
  native phase passed the **unchanged** v2 bounds, then the full rootful gate
  required the exact same source revision/digest, image ID, native agent and
  workload SHA-256s, JDK/compiler and CPUs before independently replaying
  every phase sample. All 39 native CTests and the fresh unrestricted-CPU
  profiler/kernel/JVM suites passed; the aggregate terminal was `COMPLETE`
  and policy-ineligible. No cached test or unrelated phase result can replace
  live kernel validation. This still does not qualify the incomplete default
  node-noise lane or deferred Podman parity.
  Gradle now owns a cacheable native **build-artifact package** (not CMake
  intermediate state or CTest results). The rootful, phase-only and
  profile-selected trustworthy/capacity/noise controllers validate native
  source, selected image/toolchain/build flags and every packaged file hash
  before loading binaries into per-run writable CMake directories. A second
  clean checkout restored the package `FROM-CACHE` in six seconds after the
  first built in 24 seconds; all 39 native CTests then executed afresh. The
  [cache receipt](../../evidence/tier-e-gradle-portable-cache-20260927/README.md)
  separates this from intermediate source-dirty, short matched workload
  timings and from the still-unqualified node-noise account. The original
  Docker build-volume path remains a compatibility route; it is not treated
  as a new measurement or automatically deleted.
  The later [predeclared clean `75d68260` stability
  series](../../evidence/tier-e-final-phase-stability-20260927/README.md)
  stopped on phase run 1: all six fresh native CTests executed, full mode
  passed, but unique `GetStackTrace` median 2,545,657 ns exceeded the same
  2,307,381 ns historical bound. Its terminal and any new aggregate gate
  decision are **not** complete for this revision. The previously clean
  `ae38c8ab` rootful PASS remains historical and cannot be inherited across
  source revisions. The native code-section and Java workload class hashes
  matched; this is not a basis to rebaseline or to cherry-pick a later phase
  sample. A replacement gate requires explicit operator approval.
  In the historical profile-first migration, shell launchers selected the
  checked-in trustworthy, capacity and node-noise JSON without ambient experiment variables. A
  prefixed legacy setting or explicit `--legacy-env` keeps historical env
  invocation available; an explicitly selected profile rejects conflicting
  legacy settings rather than silently ignoring them. Historical rootful gate
  shell startup also preserved the old explicit engine/image override. The new
  `tierEEndpoint` Gradle property is a machine-local socket override; the
  native build task derives its image from the same selected profile and
  rejects conflicting image overrides. Selected CPUs must belong to the
  local effective Linux affinity before runner allocation. Experiment,
  capacity, split-fixture and rootful JSON loaders reject duplicate decoded
  keys and wrong JSON primitive types (including quoted denominators);
  normal resolution retains a complete non-secret capacity schedule. These
  profile validations do not relax the 10,000-operation noise oracle.
  The bundle entrypoint bootstraps Kotlin
  tooling from the checkout and delegates source fingerprinting, native/runtime
  cache staging, manifest verification, and bundle replacement to Kotlin.
  A real native/runtime bundle built by this controller passed the historical
  shell verifier and was reused without rebuilding. The active coverage summary and stack identity
  comparison are Kotlin-owned; replay on copied immutable 2026-09-21 smoke and
  five-fork full archives matched their saved Node summaries with zero semantic
  JSON differences. Standalone Python perf and historical Node analyses
  now replay only from pinned Git revision `07dcdb22`, rather than current
  `scripts/`. The standalone perf-window leaf analysis has no active Kotlin
  equivalent; reintroducing it would require a focused tested Kotlin command.

In the historical migration, additional native release/flavour, transport
comparison, phase gate, ring decoder/mapped-drain, and focused/delivery checks
scripts launched Kotlin controllers. At that time, `TierEActiveEntrypointPolicyTest`
inventoried active `run_tier_e_*`,
`build_tier_e_*`, `compare_tier_e_*`, and `check_tier_e_*` scripts, excluding only
the explicit legacy fixture replay, and rejected a return to Node, Python, jq,
CTest, engine CLI commands, or shell matrix loops in active launchers. Native
phase medians still use the historical 125% baseline bound; the current host
phase test rejected a measured regression, which is retained as a failed gate
rather than rebaselined. The operator's `REJECT_DEFAULT_PROMOTION` decision
remains unchanged.

Completion means no active Tier E caller depends on repository-owned Bash,
Python, or Node for orchestration, protocol construction, verdicts, or
measurement policy; simple external CLI launch shims may remain. Each
replacement requires tests for malformed and incomplete evidence, preserved
source/image/native identities, real rootful Docker checks, and separate
Podman runtime evidence. Do not promote any historical diagnostic to a new
performance or containment decision merely because its tools were migrated.
