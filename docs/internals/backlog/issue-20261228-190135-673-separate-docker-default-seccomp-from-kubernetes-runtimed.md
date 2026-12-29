---
title: "Correct containerd/Docker default seccomp docs and document MazewallProcess ld-linux PT_INTERP boundary"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "docs"
target_files:
  - "docs/architecture/security-model.md"
  - "README.md"
  - "enforcer/README.md"
target_symbols:
  - "MazewallProcess"
open_questions: false
---

# [MEDIUM] Correct containerd/Docker default seccomp docs and document MazewallProcess ld-linux PT_INTERP boundary

**Context:** First, `docs/architecture/security-model.md:55` states that default `RuntimeDefault` seccomp profiles in Docker/Kubernetes "often block nested `seccomp(2)` calls (`EPERM`)" and that containers generally require a cluster-admin `Localhost` seccomp profile. Checking upstream default profiles directly shows the opposite for modern runtimes: `moby/profiles` `seccomp/default.json` (Docker default; Landlock added in `moby/moby@af819bf62`, 2022-01-30), `containerd/containerd` `contrib/seccomp/seccomp_default.go` (`seccomp` allowed since at least `v1.4.13`, `close_range` since `v1.5.0`, `landlock_*` added in `17a2831f7`, 2022-01-31 / `containerd >= 1.6.0`, verified in `v1.6.36`, `v1.7.27`, and `main`/v2.x), and `containers/common` `pkg/seccomp/seccomp.json` (CRI-O / Podman) all allow `seccomp`, `landlock_*`, and `close_range` out of the box (while returning `ENOSYS` for `clone3` without `CAP_SYS_ADMIN` — handled by Mazewall's `clone` fallback — and gating `pidfd_getfd` behind `CAP_SYS_PTRACE`). Second, `README.md:128` summarizes `PT_INTERP` bounds without stating the dynamic-loader boundary from `docs/architecture/proposal-subprocess-launcher.md:162`: granting `LANDLOCK_ACCESS_FS_EXECUTE` to `PT_INTERP` (`ld-linux`) blocks direct `/bin/sh` `execve`, but user-space `ld-linux` (`openat` + `mmap PROT_EXEC`) can still load readable `0644` ELFs inside allowed paths (and a confined `java` binary can re-exec unless `denyChildProcessFork()` is enabled), and `enforcer/README.md:141-158` documents `denyChildProcessFork()` without explicitly noting the `ld-linux` / `dlopen` dynamic-binary boundary.

**Needed:** Update `docs/architecture/security-model.md:55` (and align `README.md:63-65`) to state that modern Docker, `containerd >= 1.6`, and CRI-O/Podman default seccomp profiles permit `seccomp`, `landlock_*`, and `close_range`, and that a `Localhost` seccomp profile is needed only on older runtimes (`containerd < 1.6` lacking `landlock_*`, `containerd < 1.5` lacking `close_range`) or hardened/custom cluster profiles that restrict those syscalls (or impose an outer `USER_NOTIF` listener where `SECCOMP_FILTER_FLAG_NEW_LISTENER` returns `EBUSY`). Explicitly document the `PT_INTERP` `ld-linux` dynamic-loader / `dlopen` boundary and `denyChildProcessFork()` guidance in `README.md:128` and `enforcer/README.md:141-158`. Verify with `./gradlew validateDocRefs validateBacklog` and `git diff --check`.

---
<!-- id: issue-20261228-190135-673-separate-docker-default-seccomp-from-kubernetes-runtimed  file: issue-20261228-190135-673-separate-docker-default-seccomp-from-kubernetes-runtimed.md -->
