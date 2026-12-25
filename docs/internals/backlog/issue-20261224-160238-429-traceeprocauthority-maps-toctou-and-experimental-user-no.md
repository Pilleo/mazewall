---
title: "TraceeProcAuthority maps TOCTOU and experimental USER_NOTIF connect() sibling-thread race"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/TraceeProcAuthority.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorSessionHandler.kt"
target_symbols:
  - "TraceeProcAuthority"
  - "SupervisorSessionHandler"
open_questions: false
---

# [MEDIUM] TraceeProcAuthority maps TOCTOU and experimental USER_NOTIF connect() sibling-thread race

**Context:** TraceeProcAuthority.readable() checks /proc/<tid>/maps non-atomically before pread(/proc/<tid>/mem) (racy against sibling munmap/mremap), and experimental USER_NOTIF connect() mediation remains exposed despite unfixable sibling-thread sockaddr TOCTOU.

**Needed:** Quarantine or retire experimental USER_NOTIF connect() enforcement and harden/remove the legacy TraceeProcAuthority read path with explicit tests.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Kernel (`:enforcer` supervisor)
- **Execution Phase:** Phase A (Immediate Parallel — `enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `TraceeProcAuthority.readable()` inspects `/proc/<tid>/maps` non-atomically before `pread(/proc/<tid>/mem)`, racing sibling `munmap`/`mremap`.
- Experimental `USER_NOTIF connect()` mediation has an unfixable Linux kernel sibling-thread `sockaddr` memory TOCTOU under `SECCOMP_USER_NOTIF_FLAG_CONTINUE` (whereas Landlock ABI v4+ TCP port rules enforce `connect()` race-free inside the kernel).

### Implementation Blueprint
1. With full pre-release breaking-API permission, retire experimental `USER_NOTIF connect()` supervision in favor of kernel-enforced Landlock ABI v4+ `TcpPortPolicy` / `ProcessNetworkPolicy.AllowTcpConnect`.
2. Remove or harden legacy `TraceeProcAuthority.readable()` so `pread`/`process_vm_readv` relies on kernel EFAULT/short-read bounds + `SECCOMP_IOCTL_NOTIF_ID_VALID` sandwich rather than non-atomic `/proc/<tid>/maps` pre-checks.

### Focused Verification Gate
- Run `./gradlew :enforcer:test :enforcer:freshJvmTestFocused --tests io.mazewall.enforcer.supervisor.TraceeAuthorityIntegrationTest` and `git rm` this issue file in the resolving commit.

---
<!-- id: issue-20261224-160238-429-traceeprocauthority-maps-toctou-and-experimental-user-no  file: issue-20261224-160238-429-traceeprocauthority-maps-toctou-and-experimental-user-no.md -->
