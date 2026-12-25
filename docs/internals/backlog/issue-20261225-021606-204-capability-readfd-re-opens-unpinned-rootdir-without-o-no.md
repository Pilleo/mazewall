---
title: "Capability.ReadFd re-opens unpinned rootDir without O_NOFOLLOW and shares kernel struct file with workers allowing fcntl(F_SETFL) and flock(LOCK_EX) interference"
severity: "HIGH"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/spi/PortalChannel.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/PortalGrantRoots.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/Capability.kt,enforcer/src/main/kotlin/io/mazewall/seccomp/PortalWorkerSeccompComposer.kt"
target_symbols:
  - "PortalChannel,PortalGrantRoots,Capability,PortalWorkerSeccompComposer"
open_questions: false
---

# [HIGH] Capability.ReadFd re-opens unpinned rootDir without O_NOFOLLOW and shares kernel struct file with workers allowing fcntl(F_SETFL) and flock(LOCK_EX) interference

**Context:** openGrantedRead re-opens rootDir by pathname without O_NOFOLLOW or pinned (st_dev, st_ino) identity, probes /proc/self/fd via java.nio instead of fstat, and transfers FDs sharing the host caller's kernel struct file while allowing worker fcntl(F_SETFL), lseek, and flock(LOCK_EX)/F_SETLK locks.

**Needed:** Pin PortalGrantRoot directory FDs/identities with O_NOFOLLOW + fstat, open an independent read-only struct file per worker transfer, and block FLOCK plus F_SETLK/F_SETLKW/F_OFD_SETLK* and F_SETFL in PortalWorkerSeccompComposer.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Portals (`:portals:runtime` & `PortalWorkerSeccompComposer`)
- **Execution Phase:** Phase A (Immediate Parallel — `portals/runtime/`, coordinating 3-line `FLOCK`/`F_SETLK` rule with `Agent-Enforcer-Kernel`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `PortalChannel.kt:303-310, 369`: re-opens `rootDir` by string path without `O_NOFOLLOW` or pinned `(st_dev, st_ino)` identity, and checks `Files.isRegularFile("/proc/self/fd/...")` instead of `fstat(fd)`.
- `Capability.kt:69-77` & `ProcessBroker.kt:532-552`: `SCM_RIGHTS` transfers share the host caller's kernel `struct file` (`f_flags`, `f_pos`) while workers can call `fcntl(fd, F_SETFL, O_NONBLOCK)`, `lseek`, and `flock(fd, LOCK_EX)` / `fcntl(F_SETLK)` (holding exclusive locks on `O_RDONLY` host files across pooled lifetime).

### Implementation Blueprint
1. Open/pin `PortalGrantRoot` directories with `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` + `(st_dev, st_ino)` identity verification and validate target regular files via `fstat(fd)`.
2. Open a fresh independent read-only `struct file` per worker transfer so worker `f_pos`/`f_flags` never alias the host handle, and block `Syscall.FLOCK` plus `fcntl(F_SETLK/F_SETLKW/F_OFD_SETLK/F_OFD_SETLKW/F_SETFL)` in `PortalWorkerSeccompComposer`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `portals/runtime/` and `PortalWorkerSeccompComposer.kt`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:check :portals:runtime:integrationTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021606-204-capability-readfd-re-opens-unpinned-rootdir-without-o-no  file: issue-20261225-021606-204-capability-readfd-re-opens-unpinned-rootdir-without-o-no.md -->
