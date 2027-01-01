---
title: "KernelHound: trap access/faccessat/faccessat2 for Files.exists disk-I/O and symlink oracle coverage"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] KernelHound: trap access/faccessat/faccessat2 for Files.exists disk-I/O and symlink oracle coverage

**Context:** During PR 1 (`feat/kernelhound-ergonomics-and-oracles`) kernel verification on Linux `6.18.65 x86_64` + OpenJDK `25.0.5.1`, `strace` showed that `java.nio.file.Files.exists(path)` calls `access(path, F_OK)` rather than `statx`/`newfstatat` (`Files.size` calls `statx(..., AT_STATX_SYNC_AS_STAT, ...)`, and `Files.isSymbolicLink` calls `statx(..., AT_SYMLINK_NOFOLLOW, ...)`). Because `access`, `faccessat`, and `faccessat2` are not yet in `:platform`'s `Syscall` enum or `:kernelhound`'s `TestSyscallCatalog`, a 0-byte `Files.exists(symlinkToOutside)` existence oracle is currently invisible to `forbidDiskIo` and the read-only symlink escape guard.

**Needed:** Add `ACCESS`, `FACCESSAT`, and `FACCESSAT2` to `:platform`'s `Syscall` enum (updating `platform/api/platform.api` and C ABI oracle), monitor them in `TestSyscallCatalog`, read their path operand in `PayloadMemoryReader`, honor `AT_SYMLINK_NOFOLLOW` on `faccessat2`, and add live kernel regression coverage asserting `Files.exists(escapeLink)` fails closed under `allowReadOnlyPaths` and `allowReadWritePaths`.

---
<!-- id: issue-20270101-201433-625-kernelhound-trap-access-faccessat-faccessat2-for-files-e  file: issue-20270101-201433-625-kernelhound-trap-access-faccessat-faccessat2-for-files-e.md -->
