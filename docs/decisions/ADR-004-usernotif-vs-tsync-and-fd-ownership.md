# ADR-004: USER_NOTIF vs TSYNC Separation & Strict FD Token Ownership

- **Status:** Accepted
- **Date:** 2026-12-15
- **Area:** `:platform`, `:enforcer`, `:profiler`

## Context

1. Linux rejects combining `SECCOMP_FILTER_FLAG_TSYNC` and `SECCOMP_FILTER_FLAG_NEW_LISTENER` in one `seccomp(2)` syscall (`EINVAL`).
2. Linux `close(2)` returning `EINTR` has already closed the underlying file-descriptor integer; retrying `close(fd)` races to close another thread's newly allocated descriptor. Similarly, closing an invented integer corrupts process state.

## Decision

1. **Never combine `TSYNC` and `NEW_LISTENER`:** Process-wide profiler attachment uses Two-Step `TSYNC` (Step 1 installs the real filter with `NEW_LISTENER`; Step 2 synchronizes existing JVM threads using a single-instruction dummy `SECCOMP_RET_ALLOW` + `TSYNC`). Every dequeued `USER_NOTIF` event must receive an explicit kernel reply.
2. **Phantom-typed FD ownership:** Only genuine kernel descriptors enter `FileDescriptor<Role, State, Ownership>`. `claimForClose()` atomically retires `(fd, generation)` in `FdEpoch` **before** native `close(2)` dispatch so `EINTR`/`EIO` failures are reported without retry.

## Consequences

- Listener FDs are owned singly by `SeccompNotifLoop`; TOCTOU tracee reads require `SECCOMP_IOCTL_NOTIF_ID_VALID` before and after memory reads. See [usernotif-liveness.md](../architecture/usernotif-liveness.md) and [enforcer-landlock-workers.md](../architecture/enforcer-landlock-workers.md#fd-token-ownership).
