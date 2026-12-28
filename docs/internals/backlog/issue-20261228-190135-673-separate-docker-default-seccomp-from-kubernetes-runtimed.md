---
title: "Separate Docker default seccomp from Kubernetes RuntimeDefault and document MazewallProcess ld-linux PT_INTERP boundary"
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

# [MEDIUM] Separate Docker default seccomp from Kubernetes RuntimeDefault and document MazewallProcess ld-linux PT_INTERP boundary

**Context:** First, docs/architecture/security-model.md:55 and README.md:63-65 conflate Docker and Kubernetes by stating default RuntimeDefault seccomp profiles in Docker/Kubernetes block nested seccomp(2) calls (EPERM). Binary inspection of Docker's moby default seccomp profile vs. containerd CRI's Kubernetes RuntimeDefault shows standard Docker / Docker Compose permits seccomp(2), landlock_*, and close_range out of the box, whereas Kubernetes CRI RuntimeDefault omits seccomp(2) and requires a Localhost seccomp profile. Second, README.md:128 and enforcer/README.md summarize PT_INTERP bounds without stating the dynamic-loader boundary from docs/architecture/proposal-subprocess-launcher.md:162: granting LANDLOCK_ACCESS_FS_EXECUTE to PT_INTERP (ld-linux) blocks direct /bin/sh execve, but user-space ld-linux (openat + mmap PROT_EXEC) can still load readable 0644 ELFs inside allowed paths (and a confined java binary can re-exec unless denyChildProcessFork() is enabled), so ACE containment relies on Landlock VFS bounds, scrubbed envp, denyChildProcessFork(), and Seccomp DenyAll socket/IPC filters.

**Needed:** Update docs/architecture/security-model.md, README.md, and enforcer/README.md to distinguish standard Docker default seccomp (works out-of-the-box) from Kubernetes RuntimeDefault (requires Localhost profile), and explicitly state the PT_INTERP ld-linux dynamic-loader boundary and denyChildProcessFork() guidance; verify with ./gradlew validateDocRefs validateBacklog and git diff --check.

---
<!-- id: issue-20261228-190135-673-separate-docker-default-seccomp-from-kubernetes-runtimed  file: issue-20261228-190135-673-separate-docker-default-seccomp-from-kubernetes-runtimed.md -->
