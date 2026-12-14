---
title: "GraalVM Native Image backend"
severity: "LOW"
status: "deferred"
priority: medium
dependencies: []
component: "portal-runtime"
target_modules: []
target_files: []
target_symbols: []
open_questions: false
---

# 🟡 [Severity: LOW]: GraalVM Native Image backend

**Context:**
Explore strict executable-memory restrictions where runtime JIT compilation is unnecessary; this would offer a stronger memory-execution policy than normal HotSpot. (Java4Shell-roadmap P2 #17)

**Needed:**
1. Prototype strict executable-memory restrictions in native-image builds without runtime JIT.
2. Qualify memory-execution policy parity with the HotSpot baseline through native artifacts.
3. Wire the backend into the build and publication matrix for qualified consumers.
4. Document backend trade-offs and restrictions in release documentation.
5. Run owning focused checks and the project completion gate.

---

**Deferred (2026-12-13):** Deferred to Track 3–4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`) while Track 0–2 work focuses on `:enforcer`, `MazewallProcess`, Spring AI, and core `:profiler` stability.

---

## Deferral Reason & Unblock Path

**Reason:** Portal post-M1 hardening, batching/codec performance, and framework pilot items (note: `619` is partially superseded for root-launcher deployments by resolved `#197`, and `457` already tests current `PortalCodec` equivalence while waiting on `#684`) are deferred to Track 3–4 while Track 0–2 prioritizes `:enforcer`, `MazewallProcess`, Spring AI, and `:profiler` stability.

**Unblock Path:** Resume in Track 3–4 after Track 0–2 ships, following dependency order (`#291` -> `#201` -> `#452`, `#684` -> `#457`, `#388` -> `#106`, and delegated cgroup v2 host setup for `#932`/`#158`).

<!-- id: issue-20261120-170411-782-graalvm-native-image-backend  file: issue-20261120-170411-782-graalvm-native-image-backend.md -->
