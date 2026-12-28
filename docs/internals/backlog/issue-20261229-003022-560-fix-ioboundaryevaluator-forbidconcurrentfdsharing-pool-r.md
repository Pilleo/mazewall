---
title: "Fix IoBoundaryEvaluator forbidConcurrentFdSharing pool-reuse false positive"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] Fix IoBoundaryEvaluator forbidConcurrentFdSharing pool-reuse false positive

**Context:** In `IoBoundaryEvaluator` (`profiler/src/main/kotlin/io/mazewall/profiler/internal/testing/IoBoundaryEvaluator.kt:421-425, 452-455`), `forbidConcurrentFdSharing(true)` records `ownerLogicalThreadId` on the first `FdKind.DB_SOCKET` I/O inside a scope and never resets ownership when a pooled JDBC connection (e.g., HikariCP) is cleanly returned to the pool.

When two distinct wrapped threads sequentially borrow, use, and return the same HikariCP TCP socket within one `assertIoBoundary` scope, the second thread's I/O triggers a false-positive `CONCURRENT_FD_SHARING` violation (even though `observedInFlight` never exceeded `1` and there was zero concurrent overlap).

Reproduced empirically with an H2 TCP + HikariCP sequential pool-reuse benchmark (`D_LC7_pool_reuse_fp_caveat`):
- `dsproxy_default`: **PASS**
- `dsproxy_conn_guard` (resets owner on `Connection.close()`): **PASS**
- `TestProfiler.assertIoBoundary`: **CAUGHT** (`CONCURRENT_FD_SHARING`, false positive on sequential pool reuse)

**Needed:** Write a failing regression test demonstrating two sequential wrapped threads cleanly borrowing and returning the same pooled DB socket inside one `assertIoBoundary` scope, and distinguish true concurrent overlap / live-owner handoff from clean sequential pool return (or document explicit pool-boundary semantics if kernel-only visibility cannot distinguish return without a scope/pool hook).

---
<!-- id: issue-20261229-003022-560-fix-ioboundaryevaluator-forbidconcurrentfdsharing-pool-r  file: issue-20261229-003022-560-fix-ioboundaryevaluator-forbidconcurrentfdsharing-pool-r.md -->
