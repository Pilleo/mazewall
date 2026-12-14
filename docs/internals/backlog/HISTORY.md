# Mazewall Backlog Historical Context (2026-09 to 2026-12)

This file preserves the historical review narratives and milestone summaries previously inlined in [README.md](README.md). Archived items (`resolved`, `wont-fix`, `superseded`) live under [resolved/](resolved/).

The [Portal research roadmap](../../MazeWall_Portals_Research_and_Roadmap_v3.docx)
uses its internal revision 4 (pages 23–30) as the decision record. The December 3
Portal issues below track the work after M1: qualify the receive boundary, select
a reuse path, establish coverage, then prove one HTTP path and measure it before
expanding.

Recursive state/complexity review (2026-11-05): the [consolidated review](../reviews/2026-11-05-state-complexity-review.md)
records 20 completed reviewer sessions across six lanes and four levels including
the coordinator. Fourteen retained changes produce five new scoped issues and
nine existing-owner extensions; already-covered opportunities are not duplicated.
The focus is authoritative state/evidence, payload-bearing phases, pure decisions,
validated boundaries and actual resource retirement. Two changes are design-only;
JDBC consolidation is optional, and retained ingestion remains conditional on
retirement. No application implementation, closure or native qualification follows.

Repository-wide review (2026-11-04): the [whole-repo review and twenty work packages](../reviews/2026-11-04-repository-review.md)
link the [detailed findings](../reviews/2026-11-04-repository-review-findings.md),
[exact backlog owners/dependencies](../reviews/2026-11-04-repository-review-tracking.md)
and [verification evidence](../reviews/2026-11-04-repository-review-evidence.md).
Fifty-nine new scoped issues are indexed below; aliases reuse canonical owners,
existing issues receive expanded evidence, and no implementation or closure follows.
Frontmatter inventory confirms 325 active/739 resolved; that review's full build
failed at supervisor helper prewarm, with its initiating cause unresolved.

The [recursive follow-up](../reviews/2026-11-04-repository-review-recursive.md)
completed 18 additional review executions with working nested delegation. Six P2
residuals expand existing retention910, readiness816 and prepared888; no new issues
or closures. It also records newer passing owner build/native receipts and the
changed small-lockdown strategy, without claiming whole-checkout qualification.

BPF generation hardening (2026-11-03): the [scoped review](../reviews/2026-11-03-bpf-generation-hardening.md)
records concrete builder stages, immutable verified programs, closed instruction
types, payload validation, x32 rejection and JVM-floor/inspection fixes. Focused
host and native x32 regressions pass; the full build passed in 22m 40s. The four
implementation issues now carry that completion evidence.

BPF upstream validation (2026-11-03): the [research note](../research/bpf-upstream-validation.md)
pins Go/C/Rust sources and records reusable semantic fixtures, bytecode coverage
and Linux conformance cases. Both source-confirmed follow-ups were later
resolved: fragment-local exit validation and rejection of missing simulator verdicts.

Portal codegen hardening (2026-11-03): the [review](../reviews/2026-11-03-portal-codegen-hardening.md)
tracks seven open corrective issues (CG01–CG07): compilable type emission, complete
DTO validation, versioned schema identity, strict decoding, validation-owned worker
checkout, bounded encoding and disjoint output publication. Six groups were
reproduced; checkout lifetime is source-confirmed pending a real-worker regression.
P02/P03 reuse these corrections, and P10 measures the resulting codec rather than
owning a separate safety fix.

Portal developer experience (2026-11-03): the [implementation plan](../../superpowers/plans/2026-11-03-portal-developer-experience.md)
and [proposed design](../designs/portal/portal-developer-experience.md) organize thirteen
feature issues (P01–P13): comparable measurements, simpler builds, typed submission,
coroutine waits, warm-up, batching, state locality, file inputs, bounded replacement,
measured optimization, conditional bulk-input research, aggregate capacity checks
and tested process-boundary usage guidance. P01 now qualifies host-plus-worker memory,
queues/results and cache replication. The convenience baseline uses the existing
64 MiB default heap; custom heap/cgroup limits stay paired. The plan reuses the
existing [worker packaging](resolved/issue-20261028-230731-061-separate-production-portal-worker-packaging-from-p.md)
and [representative adoption](resolved/issue-20261028-230731-805-measure-realistic-packaged-application-adoption-an.md)
issues. P13 also qualifies abrupt host death separately from graceful close; current
coverage does not establish that cleanup guarantee. All implementation tasks remain open.
The [detailed execution guide](../../superpowers/plans/2026-11-03-portal-developer-experience-execution-guide.md)
adds junior-oriented work cards for every CG/P task, regression/verification recipes,
capacity examples and benchmark/crash-test walkthroughs; it adds no implementation
or closure evidence.

State-design review (2026-11-03): all nine findings are tracked below. Findings 1-6
reuse existing issues with updated design guidance and scope. Finding 9 is split
into two independently implementable changes; the reducer issue follows the
authoritative-state issue.

1. [Validate profile completeness against its evidence](resolved/issue-20261028-232809-819-reject-contradictory-completeness-in-imported-prof.md).
2. [Validate seccomp action payloads and unify their encoding](resolved/issue-20261028-232810-282-validate-seccomp-action-payloads-before-constructi.md).
3. [Own immutable policy collections at every construction boundary](resolved/issue-20261028-232811-132-freeze-policy-definition-collections-at-every-cons.md).
4. [Bind policy scope to validated filesystem intent](resolved/issue-20261028-232810-687-prevent-raw-policy-definitions-from-asserting-inva.md).
5. [Separate installation outcome from irreversible progress](resolved/issue-20261028-232811-964-reject-installation-receipts-containing-both-succe.md).
6. [Bind measured coverage to its observed behavior](resolved/issue-20261028-232811-578-bind-measured-profile-coverage-to-its-observed-beh.md).
7. [Make orchestrator task state authoritative for persistence](resolved/issue-20261103-083002-763-make-orchestrator-task-state-the-authoritative-per.md).
8. [Make orchestrator reducers the single pure decision path](resolved/issue-20261103-083030-072-make-orchestrator-reducers-the-single-pure-decisio.md).
9. [Bind invocation worker identity to its phase](resolved/issue-20261103-083030-086-bind-invocation-worker-identity-to-its-lifecycle-p.md) and [make broker close preparation exclusive](resolved/issue-20261103-083030-123-represent-broker-close-preparation-as-exclusive-ou.md).

Presentation readiness: twelve scoped follow-ups filed on 2026-10-13; see the
[maintained presenter guide](../../presentation/PRESENTER_GUIDE.md).
The showcase uses readable tagged JUnit tests and existing fresh-JVM fixtures,
with standard Gradle/IDE execution rather than another presentation script.
The plan reuses existing FORK, positive-CET and optional-tooling issues. Production
authority and remote retrieval remain explicit release prerequisites; benchmark
guide/ledger drift was already corrected and is not reopened.

Integration-contract completion: eighteen current task/alignment issues archived with
[actual accepted P617 receipts](../reviews/2026-10-12-integration-contract-completion.md).
Their index rows remain below with resolved links; historical/operator rows are retained.
Optional tooling87-error debt and unsupported FORK callback bypass remain active.

HotSpot 2026-10-23: [current four-lane qualification handoff](../reviews/2026-10-23-hotspot-runtime-qualification.md)
records accepted storage/native-fixture source corrections and the scoped historical
storage-doc amendment. Release/remote graph, public native, persisted live and full
quality remain blocked; issue912/528 stay open. The previous host-source plan is
complete, not reopened; no issue archive or backlog-count change follows.

Dated correction (2026-11-04) to the historical HotSpot summary above:
[issue528 was resolved on 2026-11-03](resolved/issue-20261022-221346-528-restore-profiler-test-detekt-gate-without-weakenin.md);
[issue912 remained open as of 2026-11-04](resolved/issue-20261003-180846-912-align-kubescape-hotspot-contribution-dependency-an.md) (later archived as `superseded` on `2026-12-14` into [kubescape-external-handoff.md](../designs/profiler/kubescape-external-handoff.md); upstream `kubescape/storage#455` closed `not planned`).
This amendment preserves the earlier summary as historical context and closes no issue.

Agent-development documentation resolved: [canonical build guidance, coding standards, and removal of unused workflow documents](resolved/issue-20261010-223954-987-consolidate-agent-documentation-and-remove-unused-.md).

OpenCode language-server configuration resolved: [Kotlin and C/C++ LSP startup and configuration evidence](resolved/issue-20261010-231809-473-enable-kotlin-and-c-language-servers-for-opencode.md).

Tier E attribution correctness resolved: [re-entrant path suppression and CAUSAL_UNCERTAIN](resolved/issue-20260912-232402-204-enforce-re-entrant-path-suppression-and-causal-unc.md), [process incarnation identity gating](resolved/issue-20260912-232404-647-enforce-process-incarnation-identity-gating-across.md), [sys_enter observation scope](resolved/issue-20260912-232406-760-differentiate-selected-sys-enter-observations-from.md), and [bounded dictionary streaming watermarking](resolved/issue-20260912-232409-587-integrate-bounded-dictionary-streaming-watermarkin.md).

Review-hardening scoped evidence resolved: [native boundaries](resolved/issue-20260910-225751-359-validate-native-transfers-and-descriptor-acquisiti.md), [reactor deadline](resolved/issue-20260910-225751-953-bound-user-notif-reactor-work-and-terminal-reply-o.md), [supervisor authority](resolved/issue-20260910-225752-609-record-fail-closed-supervisor-routing-and-installa.md), [isolated tests](resolved/issue-20260910-225753-174-record-isolated-test-process-and-selector-hardenin.md), [web evidence](resolved/issue-20260910-225753-764-record-web-artifact-and-complete-profile-deploymen.md), and [failure taxonomy](resolved/issue-20260910-225754-299-record-explicit-lifecycle-and-cleanup-failure-evid.md). See the [30-finding manifest](../designs/core/post-review-hardening-evidence.md#liveness-and-boundary-review-rh) and its separate final-gate record.

Review-hardening Task 9 resolved: [verifiable CLI and agent controls](resolved/issue-20260910-212626-611-make-cli-and-agent-containment-claims-verifiable.md) and [cached supervisor ptrace authority](resolved/issue-20260910-210337-751-restore-ptrace-authority-when-reusing-a-cached-sup.md).

Review-hardening Task 7 resolved: [explicit compiled worker artifacts and validated boundary metadata](resolved/issue-20260910-192121-101-compile-portal-dispatchers-in-an-explicit-worker-a.md).

Review-hardening Task 6 worker transport resolved: [terminal transport and startup failures](resolved/issue-20260910-185837-079-make-portal-worker-transport-and-startup-failure-t.md).

Review-hardening Task 6 worker baseline resolved: [process-wide worker Landlock](resolved/issue-20260907-081119-keep-portal-worker-landlock-process-scoped-not-thread-local.md).

Review-hardening Task 6 broker resolved: [bounded child output and fatal checkout retirement](resolved/issue-20260910-184603-286-contain-portal-child-output-and-retire-fatal-check.md).

Review-hardening Task 5 resolved: [terminal profiler notifications and ACK failures](resolved/issue-20260910-182202-258-make-profiler-notification-and-ack-failures-termin.md).

Task 12 resolved: [authoritative vulnerable-web lifecycle and profiling evidence](resolved/issue-20260910-020139-754-make-vulnerable-web-demo-lifecycle-and-evidence-au.md).

Task 8 resolved: [immutable profiler evidence](resolved/issue-20260910-000101-freeze-profiler-evidence-boundaries.md),
[exact strace flag parsing](resolved/issue-20260910-000102-parse-exact-strace-open-flags.md),
[architecture-aware syscall mapping](resolved/issue-20260910-000103-use-platform-syscall-metadata-in-ebpf-collector.md),
[owned strace process trees](resolved/issue-20260910-000104-own-strace-process-tree-lifecycle.md), and
[bounded Tier E lifecycle](resolved/issue-20260910-000105-bound-tier-e-retention-and-lifecycle.md).

Task 6 resolved: [Bound portal RPC transport and share closeable capability ownership](resolved/issue-20260909-205031-376-bound-portal-rpc-transport-and-share-closeable-cap.md).
