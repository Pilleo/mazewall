---
title: "SubprocessSpecCompiler crashes on dangling symlinks, over-privileges symlink write parents, promotes writes into ~/.ssh, and aborts on glibc DNS bind(AF_NETLINK)"
severity: "HIGH"
status: "open"
dependencies: []
component: "profiler"
target_files:
  - "profiler/src/main/kotlin/io/mazewall/profiler/compiler/SubprocessSpecCompiler.kt,profiler/src/main/kotlin/io/mazewall/profiler/internal/engine/SubprocessUserNotifCollector.kt,profiler/src/main/kotlin/io/mazewall/profiler/internal/engine/SyscallPathResolver.kt,platform/src/main/kotlin/io/mazewall/ffi/memory/TraceeMemoryReader.kt"
target_symbols:
  - "SubprocessSpecCompiler,SubprocessUserNotifCollector,SyscallPathResolver,TraceeMemoryReader"
open_questions: false
---

# [HIGH] SubprocessSpecCompiler crashes on dangling symlinks, over-privileges symlink write parents, promotes writes into ~/.ssh, and aborts on glibc DNS bind(AF_NETLINK)

**Context:** SubprocessSpecCompiler throws NoSuchFileException on dangling symlinks, grants parent-dir RW instead of real target on existing symlink writes, silently promotes missing writes into ~/.ssh/~/.aws//run/user, and rejects glibc DNS getaddrinfo() bind(AF_NETLINK); tidSocketCache keys by Tid instead of session/CLONE_FILES; SyscallPathResolver ignores deleted=true procfs links.

**Needed:** Handle dangling/existing symlinks safely, forbid silent promotion into sensitive dot-directories and system paths with warnings, gate bind() rejection on INET/INET6 socket evidence, scope socket protocol caching across CLONE_FILES/session, and treat deleted=true dirfds as DirFdUnresolved.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Profiler (`:profiler` `SubprocessSpecCompiler` & `SubprocessUserNotifCollector`)
- **Execution Phase:** Phase A (Immediate Parallel — `profiler/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `SubprocessSpecCompiler.kt:291-301, 376-386, 400-403, 555-573`: crashes with `NoSuchFileException` on dangling symlinks (`Files.exists(NOFOLLOW_LINKS)` is `true` -> `toRealPath()` throws); grants RW to symlink's parent dir instead of `toRealPath()` for existing symlink writes; silently promotes missing leaf writes into `~/.ssh`, `~/.aws`, `/run/user/<uid>`, `/usr/bin`, `/var/lib`; and aborts on every DNS-resolving glibc subprocess because `getaddrinfo()` calls `bind(AF_NETLINK)` and L400 checks `Syscall.BIND in behavior.syscalls` without family evidence.
- `SubprocessUserNotifCollector.kt:117, 455-470`: caches `SocketKind` per `Tid` instead of `CLONE_FILES` process/session scope, misclassifying cross-thread UDP `connect()` calls as TCP.
- `SyscallPathResolver.kt:190-194` & `TraceeMemoryReader.kt:233-261`: ignores `LinkTarget.PathTarget.deleted == true` (attributing unlinked dirfds to new live directories) and `resolveLink` truncates at 4096 bytes.

### Implementation Blueprint
1. Guard `toRealPath()` against dangling symlinks, resolve existing non-dangling symlink write targets to their real file target, block silent parent-dir write promotion into `$HOME/.*` / `/run/user/*` / `/usr/{bin,sbin,lib,lib64}` / `/var/{lib,log,spool}` (emitting explicit warnings on any promotion), and reject `bind()` only when INET/INET6 TCP/UDP bind evidence exists.
2. Scope `SocketCacheEntry` across the profiled session (or `CLONE_FILES` group) so `pidfd_getfd` runs whenever multiple socket kinds exist.
3. Treat `deleted == true` dirfds as `DirFdUnresolved` and delegate `TraceeMemoryReader.resolveLink` to `resolveLinkResult`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `profiler/` (and `TraceeMemoryReader.kt` in `:platform` if needed).
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :profiler:check :profiler:integrationTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021606-190-subprocessspeccompiler-crashes-on-dangling-symlinks-over  file: issue-20261225-021606-190-subprocessspeccompiler-crashes-on-dangling-symlinks-over.md -->
