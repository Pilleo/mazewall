---
title: "Bind approved synchronous Spring singleton operations and JDBC outcomes"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "spring-integration"
target_modules: ["integrations:spring:mazewall-spring-boot"]
target_files:
  - "integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/SpringOperationBinder.java"
  - "integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/SpringTransactionEffects.java"
  - "integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/SpringTransactionGuard.java"
  - "integrations/spring/mazewall-spring-boot/src/test/java/io/mazewall/spring/JdbcTransactionTest.java"
target_symbols: ["SpringOperationBinder", "DomainLifecycle", "SpringTransactionGuard"]
open_questions: false
updated: "2026-12-13"
---

# 🟡 [Severity: MEDIUM]: Bind approved synchronous Spring singleton operations and JDBC outcomes

**Context:**
Approved S0 proved placement only. S1 must match actual singleton/bridged method,
reviewed implementation metadata and explicit lifecycle; S2 must establish actual
synchronous JDBC propagation and honest outcomes without claiming native/resource
proof from metadata or mocks. Task 6 owns adapter changes; task 5 owns preparation.

**Needed:**
1. Bind exact reviewed existing singleton proxies; preserve advisors and reject
   unmatched required operations, unsupported results and identity drift.
2. Prepare explicitly, drain boundedly and retain unfinished runtime owners.
3. Verify all seven JDBC propagation modes with embedded H2, evidence-before-commit,
   ordinary business semantics and independent transaction-effect outcomes.
4. Review S1/S2 before S3. Fresh native and packaged proof remain coordinator gates.

**S1 evidence:** focused host tests and owning SpotBugs analysis in assigned worktree
`build/fleet-spring-release-evidence/s1-green-2.log`; bridge regression failed in the
preceding executable red run. See module S1-S2-contract.md for the exact limitations
and the required preparation seam. No native protection/resource pinning claim.

**S2 evidence:** real H2 2.4.240 / Spring7.0.9 under BOM4.1.1; both supported
qualified managers, all seven propagations, savepoints, diagnosis/beforeCommit,
business semantics, delivery separation and committed/rolled-back/unknown outcomes.
Security behavioral red cases proved hidden BeanFactory qualified-manager substitution,
equals-based datasource drift and a fatal rollback wrapper hiding Error from the
owned dispatcher; corresponding adapter fixes retain standard Spring transaction
implementation and restore fatal identity on-worker. Composed reviewed beans share
an explicitly approved identical fixed policy/resource generation; no unions.
Full focused host/analysis evidence and logs are in task-6-checkpoint/report.

**Remaining:** task-5 typed PreparedOperationResources integration and finished-JAR
digest alignment, native owned JDBC/denial/cancellation proof, reviewed S1/S2,
packaged consumer/Boot origin support and S3. Issue remains open; coordinator owns
backlog row/count integration. No archive or release-ready claim.

**Review round 1 corrections:** S1-1 public-only discovery omitted required non-public
declarations. Behavioral red/green now covers package-private singleton scope and bound
private/protected/inherited required declarations, retaining interface/bridge behavior.
S2-1 savepoint notification preceded actual JDBC rollback; intent now remains UNKNOWN
until the exact Spring held-savepoint completion path confirms success. Real rollback-
to-savepoint faults, caught outer commit/uncertainty/full rollback and same-physical-
transaction descendants are verified; independent REQUIRES_NEW commit remains intact.
Related fixture correction binds JdbcTemplate and manager to the SAME fault-wrapped
datasource and asserts active resource identity. Earlier fault-mode raw-datasource
logs alone are not managed SQL-effect proof. TASK5-ADOPTION-PLAN.md defines the gated
typed-owner/JAR adoption and coordinator/root update without copying unreviewed core.

## Optional state-design opportunity — 2026-11-05

[Recursive review F-01](../reviews/2026-11-05-state-complexity-review.md),
**P3 design-only; no additional JDBC defect established**. The private effect
ledger in `SpringTransactionEffects.java:105–125` uses `outcome`, nullable
`completionThread` and `rollbackRequested` to represent pending, rollback intent
and completed uncertainty. Its projection shares precedence rules with
`SpringTransactionGuard.java:169–193`. Reviewed callers currently guard them.

When touching the owned S2 outcome slice, consolidate that projection into one
private exhaustive decision over payload-bearing progress/evidence states,
removing the redundant tuple rather than adding another owner. Preserve public
Outcome/report compatibility, retained intent/confirmation evidence and physical
worker checks. Spring/JDBC calls, savepoint identity maps, callback descendant
rereads, ambiguity detection and report publication remain effects.

A bounded pure table should prove: intent is not rollback success; failed or
ambiguous savepoint rollback stays UNKNOWN under outer commit/uncertainty;
confirmed rollback survives outer completion; whole rollback may confirm
same-transaction descendants, never independent REQUIRES_NEW work; pending and
completed UNKNOWN remain distinct. Keep real same-datasource/fault-wrapped H2
tests as interpreter proof. This optional maintainability improvement is not a
new release blocker and must not displace the concrete fatal-identity repair below.

---
## Repository-review expansion — 2026-11-04

[SPR-01](../reviews/2026-11-04-repository-review-findings.md#spr-01) freshly reproduces
fatal Error replacement when JDBC rollback also fails. Preserve the original fatal at the
owned boundary with rollback failure attached and UNKNOWN transaction outcome; prove failed
generation/non-reuse in the actual adapter regression. The successful-rollback fatal and S2
qualified-manager fixes remain present. Retained S0 effective-manager selection belongs to838;
new SPR-02 owns framework phase-timeout runtime-plus-dependency retention. These residuals do
not erase the earlier accepted adapter slice or authorize widening async/advisor contracts.

## Resolution (2026-12-13)

- Fixed `SPR-01` in `SpringTransactionGuard.QualifiedJdbcTransactionInterceptor.completeTransactionAfterThrowing` (`integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/SpringTransactionGuard.java`): when `super.completeTransactionAfterThrowing(...)` throws (for example `TransactionSystemException` on failed JDBC `rollback()`), an original `Error` (unwrapping `TransactionalFailureBridge`) is rethrown with the rollback failure attached via `addSuppressed`, preserving `Outcome.UNKNOWN`, `SpringTransactionEffects.executionFailure`, and generation retirement/quarantine while keeping ordinary Spring rollback exceptions intact for non-`Error` failures.
- Added `Fault.ROLLBACK_FAILURE` and four regression tests in `JdbcTransactionTest.java` covering raw `Error`, diagnosed `TransactionalFailureBridge(Error)`, ordinary `RuntimeException` control, and `ManagedRuntimeDispatcher` generation non-reuse.
- Verified with `./gradlew -PincludeSpringIntegration=true :integrations:spring:mazewall-spring-boot:check --console=plain` (all tests, `spotbugsMain`, and JaCoCo coverage checks green).

---
<!-- id: issue-20261008-033416-558-bind-approved-synchronous-spring-singleton-operati  file: issue-20261008-033416-558-bind-approved-synchronous-spring-singleton-operati.md -->
