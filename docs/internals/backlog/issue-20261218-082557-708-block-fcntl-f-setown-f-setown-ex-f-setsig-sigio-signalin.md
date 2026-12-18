---
title: "Block fcntl F_SETOWN/F_SETOWN_EX/F_SETSIG SIGIO signaling in SubprocessSeccompComposer on Landlock ABI v1-v5"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] Block fcntl F_SETOWN/F_SETOWN_EX/F_SETSIG SIGIO signaling in SubprocessSeccompComposer on Landlock ABI v1-v5

**Context:** On Landlock ABI v1–v5 (where `LANDLOCK_SCOPE_SIGNAL` is unavailable), `SubprocessSeccompComposer` blocks `kill`/`tgkill`/`pidfd_send_signal` against `parentTgid`, but does not inspect `fcntl(2)`. A same-UID `MazewallProcess` child holding an inherited pipe or `socketpair` FD can call `fcntl(fd, F_SETOWN | F_SETOWN_EX | F_SETSIG, parentTgid)` + `O_ASYNC` to deliver `SIGIO` (default disposition: terminate) to the host JVM whenever the host writes to that FD.

**Needed:** Add BPF argument rules on `Syscall.FCNTL` in `SubprocessSeccompComposer` denying `F_SETOWN`, `F_SETOWN_EX`, and `F_SETSIG` with `EPERM`, backed by `SubprocessSeccompComposerTest` BPF simulations across `x86_64`/`aarch64` and a kernel integration regression test.

---
<!-- id: issue-20261218-082557-708-block-fcntl-f-setown-f-setown-ex-f-setsig-sigio-signalin  file: issue-20261218-082557-708-block-fcntl-f-setown-f-setown-ex-f-setsig-sigio-signalin.md -->
