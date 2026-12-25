---
title: "PortalIsolatedLauncherService workers bypass PortalWorkerSeccompComposer and unshare --ipc, and PortalIsolatedHostIdentityCatalog checks only ruid/rgid and crashes on ESRCH"
severity: "HIGH"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/worker/src/main/kotlin/io/mazewall/portal/worker/PortalWorkerMain.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/internal/PortalIsolatedLaunchCommand.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/internal/PortalIsolatedLinuxLauncherBackend.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/internal/PortalIsolatedHostIdentityCatalog.kt"
target_symbols:
  - "PortalWorkerMain,PortalIsolatedLaunchCommand,PortalIsolatedLinuxLauncherBackend,PortalIsolatedHostIdentityCatalog"
open_questions: false
---

# [HIGH] PortalIsolatedLauncherService workers bypass PortalWorkerSeccompComposer and unshare --ipc, and PortalIsolatedHostIdentityCatalog checks only ruid/rgid and crashes on ESRCH

**Context:** Isolated workers (--isolated-launch-id) fall back to staticWorkerPolicies() (leaving CAPSET, IOCTL, FCNTL, KEYCTL, PERF_EVENT_OPEN, and host SysV IPC unblocked without unshare --ipc or CapPrm/CapInh==0 checks); PortalIsolatedHostIdentityCatalog parses only column 1 of Uid:/Gid: (ignoring euid/suid/fsuid/Groups:) and crashes on raced procfs IOException(ESRCH).

**Needed:** Enforce PortalWorkerSeccompComposer on isolated workers, add --ipc to unshare, verify CapPrm==0 and CapInh==0, parse all 4 UID/GID columns plus Groups: across /proc/*/task/*/status, and handle raced ESRCH process exits.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Portals (`:portals:runtime`, `:portals:worker`)
- **Execution Phase:** Phase A (Immediate Parallel — `portals/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `PortalWorkerMain.kt:73-75, 241, 596-631`: isolated workers (`--isolated-launch-id`) bypass `PortalWorkerSeccompComposer` and fall into `staticWorkerPolicies()`, leaving `CAPSET`, `IOCTL`, `FCNTL`, `PERF_EVENT_OPEN`, `KEYCTL`, metadata mutation, and SysV/POSIX IPC open while `PortalIsolatedLaunchCommand.kt:82` runs `unshare` without `--ipc` and `PortalIsolatedLinuxLauncherBackend.kt:290` omits `CapPrm == 0 && CapInh == 0`.
- `PortalIsolatedHostIdentityCatalog.kt:18-27, 46-57`: parses only column 1 (`ruid`/`rgid`) of `Uid:`/`Gid:` (missing `euid`/`suid`/`fsuid`/`Groups:` across `/proc/<pid>/task/*/status`) and catches only `NoSuchFileException`, crashing startup on raced `IOException(ESRCH)` when unrelated host processes exit.

### Implementation Blueprint
1. Unify `PreExecMode.Disabled` / isolated workers onto `PortalWorkerSeccompComposer` + Landlock ABI 8 `TSYNC`, add `--ipc` to `unshare` in `PortalIsolatedLaunchCommand.kt:82`, and assert `CapPrm == 0L && CapInh == 0L` in `PortalIsolatedLinuxLauncherBackend.kt:290`.
2. Parse all 4 columns of `Uid:`/`Gid:` and all `Groups:` entries across `/proc/<pid>/task/*/status` in `PortalIsolatedHostIdentityCatalog`, and gracefully skip raced process exits (`IOException` when `!Files.exists(process)`).

### Module Boundary & Parallel-Agent Guardrails
- Touch `portals/runtime/` and `portals/worker/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:check :portals:worker:check :portals:runtime:integrationTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-529-portalisolatedlauncherservice-workers-bypass-portalworke  file: issue-20261225-021605-529-portalisolatedlauncherservice-workers-bypass-portalworke.md -->
