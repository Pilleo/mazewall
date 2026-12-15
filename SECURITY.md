# Security Policy

Read the [mazewall Threat Model](docs/architecture/security-model.md) and [API Stability Policy](STABILITY.md) before relying on mazewall for production isolation.

## Supported Versions

Only the current development preview on `master` (targeting `0.1.0-alpha.1` on Linux x86-64 with HotSpot JDK 25) receives security fixes. Older snapshot builds are unsupported.

| Version / Branch | Supported |
|---|---|
| `master` (`0.1.0-alpha.1` preview) | Yes |
| Earlier snapshots | No |

## Reporting a Vulnerability

Do **not** open public GitHub issues for suspected security vulnerabilities, sandbox escapes, FFM memory-safety bugs, or kernel containment bypasses.

Report vulnerabilities privately via GitHub Security Advisories:

- <https://github.com/Pilleo/mazewall/security/advisories/new>

Include:

- Target module and API entry point (`ProcessLockdown`, `ContainedExecutors`, `ManagedRuntime`, `:portals:*`, or `:profiler`)
- Linux kernel version, architecture, JDK version, and container runtime/seccomp profile (for example Docker/Kubernetes `RuntimeDefault` vs `Localhost`)
- Minimal reproducer and observed vs expected containment outcome

## Threat Boundaries & Hardening Expectations

- **Process-wide baseline first:** Thread-scoped containment (`Landlock` / per-thread `seccomp`) does not isolate sibling JVM threads or pre-opened descriptors on its own; see [docs/architecture/security-model.md](docs/architecture/security-model.md).
- **Fail-closed semantics:** Containment and permission errors must never be silently downgraded or bypassed.
- **No `GITHUB_TOKEN` handling:** Never expose or embed repository/package credentials in applications or policy reports.
