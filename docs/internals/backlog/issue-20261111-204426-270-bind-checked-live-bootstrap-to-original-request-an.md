---
title: "Bind checked live bootstrap to original request and runtime references"
severity: "MEDIUM"
status: "deferred"
priority: high
dependencies: []
component: "core"
target_modules: [platform, enforcer]
target_files:
  - "platform/src/main/kotlin/io/mazewall/ffi/internal/RealNativeStackContexts.kt"
  - "platform/src/test/kotlin/io/mazewall/ffi/internal/RealNativeStackContextsTest.kt"
  - "enforcer/src/test/kotlin/io/mazewall/ffi/internal/OwnedStackScopingPackagedBridge.kt"
  - "enforcer/src/test/kotlin/io/mazewall/ArchitectureTest.kt"
target_symbols:
  - "RealNativeStackContexts"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Bind checked live bootstrap to original request and runtime references

**Context:**
Scoped child of issues 842 and 885: preserve existing live bootstrap while representing an actually checked native adapter bound to exact original identity and runtime references.

**Needed:**
1. Implement typed checked/refused outcomes bound to the exact original request and runtime references, preserving the old bootstrap descriptors, default Unsupported behavior, JNI check/lookup ordering and raw failure causes.
2. Audit actual JVM constructors, synthetic bridges and sealed implementation visibility. Exercise a genuine protected main-JAR/Only-DSO positive with distinct equal request and distinct snapshot refusals before a single Reserve and retirement.
3. Keep helper and canonical acquisition association separate; add no public authority provider, native ABI change or activation claim. Existing issues 842 and 885 remain open.

---

## Deferral Reason & Unblock Path

**Reason:** Bounded B5/T4/B6 Stage 1 prerequisites (`348`, `759`, `013`, `856`, `892`, `423`, `405`, `270`, `335`, `569`, `368`, `328`) are already implemented and passing host/native tests, while production Live guards intentionally remain closed across `ManagedRuntime`, `OwnedDomain`, `ContainedExecutors`, and `SupervisorInstaller` pending Tier-E native prerequisites (`477`, `781`, `840` active in `feat/tier-e-agent-operator`), pinned-JDK JVMTI re-entry guard & mapped-library reconciliation (`957`), trusted production manifest/`NoWriters` custody (`842`), and security-reviewed B6 Stage 2 self-read/resource policy (`885`, `094`).

**Unblock Path:** Merge `feat/tier-e-agent-operator` (`477`/`781`/`840`), complete security review for `957`/`842`/B6 Stage 2 self-read & resource policy, and pass live `USER_NOTIF` + protected-native qualification before lifting production Live guards.

<!-- id: issue-20261111-204426-270-bind-checked-live-bootstrap-to-original-request-an  file: issue-20261111-204426-270-bind-checked-live-bootstrap-to-original-request-an.md -->
