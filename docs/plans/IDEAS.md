# Mazewall Future Ideas & Unscheduled Enhancements

Unscheduled enhancements and exploratory R&D ideas live here instead of occupying active slots in [the backlog](../internals/backlog/README.md). Promote an item into an OpenSpec change (`openspec/changes/`) or a scoped issue only when actively scheduled.

## Core Containment & Architecture (Tracks 1–3)

- **Static AOT reachability assessment for thread-containment eligibility** — Evaluate whether AOT/bytecode reachability analysis can certify when in-process thread containment is sound ([issue-20260807-210802](../internals/backlog/resolved/issue-20260807-210802-aot-thread-containment-eligibility-assessment.md)).
- **Live listener proxy + FD-injection design** — Explore combining `SECCOMP_RET_USER_NOTIF` `ADDFD` proxying with verified stacktrace scoping beyond `MazewallProcess` ([issue-068](../internals/backlog/resolved/issue-068-supervisor-proxy-pattern-fd-injection-stacktrace-scoping.md)).
- **Owned dedicated-worker contained executor lifecycle** — Allow contained executors to own dedicated worker threads once maintainer threat-vs-maintenance review justifies seccomp-thread lifetime risk ([issue-20260808-032520](../internals/backlog/resolved/issue-20260808-032520-owned-contained-executor-lifecycle.md)).
- **Older-kernel policy fallbacks** — Document and support controlled capability negotiation for older Linux kernels below mainline ABI baselines ([issue-20261120-170411-175](../internals/backlog/resolved/issue-20261120-170411-175-older-kernel-support.md)).
- **Controlled worker spawning (`MazewallProcess` / `clone3`)** — Support finely scoped child-process spawning with bounded privileges inside workers ([issue-20261120-170351-396](../internals/backlog/resolved/issue-20261120-170351-396-controlled-worker-spawning.md)).
- **Smaller worker authority & stronger identity isolation** — Further shrink ambient worker privileges and isolate worker OS identities ([issue-059](../internals/backlog/resolved/issue-20261120-170410-059-smaller-worker-authority.md), [issue-619](../internals/backlog/resolved/issue-20261120-170410-619-stronger-identity-isolation.md)).
- **Additional CPU architectures (`s390x`, `ppc64le`, `riscv64`)** — Expand `Arch` syscall metadata and BPF conformance when CI runners exist ([issue-20260823-172004](../internals/backlog/resolved/issue-20260823-172004-additional-architecture-coverage.md)).
- **`SealedProcessSpawner` (opt-in pre-lockdown binary-catalog spawner)** — Fork one minimal helper before `ProcessLockdown.install(NO_EXEC_HOTSPOT)` under a pre-exec Landlock `EXECUTE` allowlist pinned strictly to an operator-declared binary catalog so Tier 1 `NO_EXEC_HOTSPOT` can coexist with `MazewallProcess` and Portal worker replacement ([ai-agent-threat-coverage-and-strategy.md](../internals/research/ai-agent-threat-coverage-and-strategy.md)).
- **Pre-connected `socketpair` proxy FD for `MazewallProcess`** — Pass a pre-connected UDS proxy FD into `MazewallProcess` to enable unbypassable external egress proxy routing on Linux 5.13+ while keeping `socket(AF_UNIX)` and `AF_INET`/`AF_INET6` denied ([ai-agent-threat-coverage-and-strategy.md](../internals/research/ai-agent-threat-coverage-and-strategy.md)).

## Process Portals Post-M1 Roadmap (Track 4+)

- **GraalVM Native Image backend** — Build native-image worker and static capability-ceiling support ([issue-782](../internals/backlog/resolved/issue-20261120-170411-782-graalvm-native-image-backend.md)).
- **Bounded Portal batching** — Support explicit batch contracts over Portal RPC ([issue-291](../internals/backlog/resolved/issue-20261103-090026-291-provide-bounded-portal-batching-over-explicit-batc.md)).
- **Portal codec & transport optimization** — Measure and reduce codec/transport latency and evaluate schema-backend alternatives ([issue-201](../internals/backlog/resolved/issue-20261103-090027-201-reduce-measured-portal-codec-and-transport-overhea.md), [issue-684](../internals/backlog/resolved/issue-20261203-020603-684-compare-the-portal-codec-with-one-schema-backend.md)).
- **Immutable bulk-input transport** — Evaluate read-only shared/bulk input passing for large Portal payloads ([issue-452](../internals/backlog/resolved/issue-20261103-090027-452-evaluate-an-optional-immutable-bulk-input-transpor.md)).
- **Live resource remote handles** — Represent stateful host/worker resources across Portal RPC boundaries ([issue-008](../internals/backlog/resolved/issue-20261203-020604-008-represent-live-resources-as-portal-remote-handles.md)).
- **Passive Java record DTO allowlist & constructor equivalence** — Tighten codegen DTO reconstruction guarantees ([issue-274](../internals/backlog/resolved/issue-20261202-214752-274-restrict-portal-dto-reconstruction-to-an-allowlist.md), [issue-457](../internals/backlog/resolved/issue-20261203-071022-457-qualify-portal-dto-constructor-equivalence.md)).
- **Micronaut JSON HTTP pilot & Spring Jackson assessment** — Intercept one finite HTTP JSON body via Micronaut first, then evaluate Spring Jackson ([issue-388](../internals/backlog/resolved/issue-20261203-020603-388-intercept-one-finite-micronaut-json-body.md), [issue-106](../internals/backlog/resolved/issue-20261203-071023-106-assess-spring-jackson-portal-integration-after-the.md)).
- **Pre-exec Landlock inheritance & codegen-free `RawPortal`** — Spawn `:portals:worker` via `MazewallProcess`'s `posix_spawn` to lower `:portals` from Linux 7.0+ (ABI v8) to Linux 5.13+ (ABI v1) and add a raw `(toolId, ByteArray, ReadFds) -> ByteArray` entrypoint without Gradle KotlinPoet codegen ([ai-agent-threat-coverage-and-strategy.md](../internals/research/ai-agent-threat-coverage-and-strategy.md)).

## Profiler, Benchmarking & DX

- **Security-oriented profiling harness** — Automated adversarial workload fuzzing to harden profiler coverage before enforcement ([issue-295](../internals/backlog/resolved/issue-20261120-170412-295-security-oriented-profiling.md)).
- **Coroutine/structured-concurrency daemon refactor** — Only revisit if blocking I/O or `io_uring` bottlenecks appear in `:profiler` daemon ([issue-019](../internals/backlog/resolved/issue-019-refactor-profiler-daemon-to-use-coroutines-structured-concur.md)).
- **Packaged app adoption & containment cost benchmark** — Measure realistic end-to-end containment overhead once Track 1–2 APIs settle ([issue-805](../internals/backlog/resolved/issue-20261028-230731-805-measure-realistic-packaged-application-adoption-an.md)).
- **Unfamiliar-developer feature tour rehearsal** — Live DX walkthrough of docs, quickstart, and examples after Track 0–2 stabilization ([issue-256](../internals/backlog/resolved/issue-20261013-005319-256-rehearse-the-complete-feature-tour-with-an-unfamil.md)).
- **Subprocess substrate profiling (`SUBPROCESS_USER_NOTIF`)** — Profile static binary dependencies once while passing dynamic session paths explicitly in code, superseding "Agentic Profiler Flavour" path-template inference ([ai-agent-threat-coverage-and-strategy.md](../internals/research/ai-agent-threat-coverage-and-strategy.md)).

## Kotlin API Ergonomics (Long-Term)

- **Algebraic policy composition (`Semigroup`/`Monoid`)** — Explore formalizing policy combination laws ([issue-012](../internals/backlog/resolved/issue-012-algebraic-policy-composition-semigroupmonoid.md)).
- **Phantom types for sandboxed thread-pool constraints** — Compile-time separation of thread containment tokens ([issue-028](../internals/backlog/resolved/issue-028-phantom-types-for-thread-pool-containment-constraints-sandbo.md)).
- **Context parameters for memory & engine scopes** — Re-evaluate once Kotlin `-Xcontext-parameters` stabilizes without hurting Java 22 interop ([issue-071](../internals/backlog/resolved/issue-071-introduce-context-parameters-for-memory-and-engine-scopes.md)).
