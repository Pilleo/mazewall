---
title: "AI Agent Threat Coverage, OWASP Mapping, and Strategy Evaluation"
scope: "enforcer | portals | profiler | strategy"
critical_syscalls: ["seccomp", "landlock_restrict_self", "execve", "execveat", "posix_spawn", "connect", "socket", "prlimit64"]
target_files:
  - "STABILITY.md"
  - "docs/plans/ROADMAP.md"
  - "docs/architecture/security-model.md"
  - "docs/architecture/proposal-subprocess-launcher.md"
  - "docs/architecture/portals.md"
keywords: ["ai-agents", "owasp-agentic-2026", "owasp-llm-2025", "lethal-trifecta", "mcp", "mazewall-process", "threat-model"]
---

# AI Agent Threat Coverage, OWASP Mapping, and Strategy Evaluation

* **Date:** 2026-12-14 (updated 2026-12-25 for shipped Wave 1 / Track 2 facts)
* **Status:** Active analysis (informs [the Master Strategy Roadmap](../../plans/ROADMAP.md); non-normative design record)
* **Runtime Envelope:** Linux `x86_64`, JDK 25+ (`--release 25`; see [STABILITY.md](../../../STABILITY.md))

## 1. Executive Verdict

**Do not** pivot Mazewall into an "AI Agent Security Platform" or build premature AI-framework adapter modules (`spring-ai-agent`, `ToolCallback` wrappers, or an Agentic Profiler) ahead of core delivery. **Do** treat sandboxed subprocess execution (`MazewallProcess`) as Mazewall's primary launch wedge for Linux JVM services — including AI agents running local CLI tools or `stdio` MCP servers — strictly **after** publishing `:platform` and `:enforcer` to Maven Central.

Four codebase and ecosystem realities drive this conclusion:

1. **Narrow L7 coverage:** Mazewall covers roughly 0–5% of risks for typical SaaS/API agents and a narrow OS post-exploitation slice for CLI/file agents. Most OWASP Agentic (2026) and LLM (2025) risks occur at L7 (prompts, OAuth/IAM scopes, RAG/vector stores, SQL/NoSQL sinks, authorized API exfiltration, and multi-tenant semantic caches), where Seccomp and Landlock have zero visibility.
2. **Cross-platform & packaging wall:** Direct `:portals` workers now run on Linux 5.13+ (Landlock ABI v1+ pre-exec; ABI v8+ post-exec retained only for `PortalIsolatedLauncherService`) and `MazewallProcess` / `PreConnectedProxy` / `SealedProcessSpawner` are shipped experimental (no longer 0 lines of code).
3. **Five-layer enterprise deployment wall:** Today consumers have no Maven Central artifact (`git clone` + JDK 25 + Clang BPF needed to build locally), JDK 25 + `x86_64` only ([STABILITY.md](../../../STABILITY.md), [enforcer/build.gradle.kts](../../../enforcer/build.gradle.kts)), Linux-only enforcement (no macOS/Windows developer laptops), `glibc >= 2.34` for `MazewallProcess` `STRICT` `addclosefrom_np` (plus outer container `close_range` permission), and Kubernetes `RuntimeDefault` seccomp blocking nested `seccomp(2)` (requiring a cluster-admin `Localhost` seccomp profile via DaemonSet or Security Profiles Operator; see [security-model.md](../../architecture/security-model.md)).
4. **Tier 1 `NO_EXEC` mutual exclusion (opt-in escape hatch shipped):** [ContainmentChildLaunch.kt](../../../enforcer/src/main/kotlin/dev/mazewall/enforcer/api/ContainmentChildLaunch.kt) refuses ambient child launches whenever *any* Mazewall Seccomp filter is installed. Opt-in `SealedProcessSpawner` (Track 2C, experimental) restores `MazewallProcess` launches under Tier 1 `NO_EXEC_HOTSPOT` while recording `spawnerChannelOpen = true` on `ProcessLockdown.Installation` (`false` remains the default hard lock).

## 2. Ground-Truth Mechanism Matrix (Shipped vs. Designed)

| Mechanism | Repo Status (2026-12-25) | True Isolation Boundary | Hard Prerequisites | What It Stops | What It Cannot Stop |
|---|---|---|---|---|---|
| **M1: Tier 1 Process Lockdown** (`ProcessLockdown.install(Preset, RuntimeProfile)` / `ContainedExecutors.installOnProcess(Policy.NO_EXEC_HOTSPOT)`) | **Shipped Preview** (GitHub Packages only; not on Maven Central) | Whole JVM process (`SECCOMP_FILTER_FLAG_TSYNC` + `PR_SET_NO_NEW_PRIVS`) | Linux `x86_64` 3.17+, JDK 25, K8s `Localhost` seccomp; rejects `-XX:OnError` / `-XX:OnOutOfMemoryError` ([ProcessFilterInstaller.kt](../../../enforcer/src/main/kotlin/dev/mazewall/seccomp/ProcessFilterInstaller.kt)) | `execve`, `execveat`, `memfd_create`, `io_uring_setup`, `io_uring_enter`, unsafe `prctl`, `clone3` (`ENOSYS`), setuid/file-cap escalation (`fork`/`vfork`, non-`CLONE_THREAD`/`CLONE_NEW_*` `clone`, `ptrace`, `process_vm_*`, `pidfd_getfd` need `Preset.MAZEWALL_STRICT`) | File I/O, outbound HTTP/DB/API calls, heap secrets, pure-Java logic. **Blocks later `MazewallProcess` and `:portals` launches.** |
| **M2: Tier 2 Owned Workers** (`ManagedRuntime` + Landlock + Seccomp) | **Shipped Experimental** | Single OS platform thread (**shared JVM heap, `System.getenv()`, FD table, sibling threads**) | Linux 5.13+ (Landlock ABI v1+). Live-stack native scoping is disabled/non-instantiable ([LiveListenerHandler.kt](../../../enforcer/src/main/kotlin/dev/mazewall/enforcer/internal/supervisor/LiveListenerHandler.kt)); legacy `agent-sandbox-demo` `vfork` scoping is bypassed in JDK 25 `FORK` mode ([agent-sandbox-demo README](../../../demos/agent-sandbox-demo/README.md)) | Confused-deputy data-plane actions on trusted synchronous code (VFS path restriction, `NO_NETWORK` for *new* sockets) | **Not an ACE boundary.** Hostile/LLM-generated Java code escapes via `CompletableFuture.runAsync`, virtual threads, shared heap secrets, or pre-opened DB/HTTP pools. |
| **M3: `MazewallProcess`** | **Shipped Experimental** (incl. Track 2A `PreConnectedProxy` and Track 2C opt-in `SealedProcessSpawner`) | Separate OS process (`posix_spawn` + Landlock + Seccomp + `PT_INTERP` + minimal synthetic env) | Linux 5.13+ (`AllowTcpConnect`: 6.7+/ABI v4; signal/abstract-UDS scope: 6.12+/ABI v6; audit: 6.15+/ABI v7); `glibc >= 2.34` for `STRICT`; outer seccomp allows `seccomp` + `close_range`; Linux-only | Host env secret leaks, host VFS outside workspace, `DenyAll` network, `PreConnectedProxy` FD-3 mediation, same-UID parent memory/signal/scheduler attacks, `memfd_create`, kernel LPE syscalls (`io_uring`, `bpf`, `userfaultfd`). Target ~300–800 µs; zero `CLONE_NEWUSER` | Shared host kernel. **No CPU/RAM/PID quotas in v1** (fork bombs / OOM unmitigated). **No L7 IP/hostname/SSRF filter** (`AllowTcpConnect` is port-only and breaks UDP DNS). Dynamic binaries can still `execve(ld-linux, ...)` / `dlopen()` readable ELFs inside their sandbox ([proposal-subprocess-launcher.md](../../architecture/proposal-subprocess-launcher.md)). Rejects `#!` shebangs. |
| **M4: Process Portals** (`:portals:runtime`/`:worker`/`:codegen`) | **Shipped Experimental** (Wave 1 hardened + codegen-free `RawPortal`) | Separate JVM process + heap + FD table; fixed no-exec/no-net/read-only policy; optional cgroups v2; strict env & JPMS `--module-path` default | **Linux 5.13+ (ABI v1+ pre-exec Landlock + `TSYNC` Seccomp with `selfPid`-only signals)** for direct workers and `RawPortal`. Separate UID/PID/mount namespace daemon `PortalIsolatedLauncherMain` retains post-exec ABI v8+ `TSYNC` ([PortalIsolatedLauncherService.kt](../../../portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalIsolatedLauncherService.kt), [portal-service-isolation.md](../../guides/portal-service-isolation.md)). | Full JVM heap/secret isolation for risky first-party JVM parsers via validated DTOs or `RawPortal` + one-way `Capability.ReadFd`. Survives Java RCE and native JNI/FFM ACE inside worker; includes `PortalBrokerWatchdog` orphan halt, cooldown restarts, `PortalRuntimeOptions`, and `PortalWorkerCrashReport`. | JVM bytecode only (cannot run Python/Node/CLIs, write workspace files, or open network). Shared pool is one confidentiality domain ([portals.md](../../architecture/portals.md)). |

## 3. Specific AI Agent Attacks: Prevented vs. Unprevented

### 3.1 Attacks Mazewall Can Stop

| Attack Scenario | 2025–2026 Real-World Examples | Shipped Today | Post-Track-1 (`MazewallProcess`) | Honest Boundary |
|---|---|---|---|---|
| Unintended shell-out RCE inside a non-exec JVM agent/RAG service | LangGrinch (`CVE-2025-68664`), LiteLLM (`CVE-2026-42271`) | **Yes (M1)** | **Yes (M1)** if host does not spawn M3 | Blocks `execve`/`execveat`/`memfd`/`io_uring`; does not block heap secret theft or L7 HTTPS exfil. |
| Compromised/injected local `stdio` MCP or CLI tool stealing `~/.ssh`, `~/.aws`, host env, or opening a reverse shell | Figma MCP (`CVE-2025-53967`), iOS Sim MCP (`CVE-2025-52573`), WeKnora (`CVE-2026-30861`), MCP SDK stdio (`CVE-2026-30623`), Cursor trojan | **Partial (M3 experimental, `DenyAll`)** | **Yes (M3 under `DenyAll`)** | **Highest-value wedge** (Java input checks cannot stop native C/Python/Node 0-days). Does not block prompt poisoning over stdout JSON-RPC; networked MCP (`AllowTcpConnect(443)`) can still exfiltrate its own tokens/workspace to `evil.com:443` without an external firewall+proxy; no fork-bomb/OOM caps in v1. |
| Prompt-injected file path traversal in a JVM tool | Spring AI (`CVE-2026-41863`), `CVE-2026-34070` | **Partial (M2)** | **Yes (M2 / M3)** | Weak pitch for M2 alone: a 2-line portable Java canonicalization check fixes `CVE-2026-41863` across OSes without JDK 25 or shared-heap caveats. |
| Hostile RAG ingestion document (`PDF`/`XML`/`Office`) exploiting parsers or CLI extractors | Enterprise RAG document-reader CVEs | **M3 / M4 (Linux 5.13+)** / M1+M2 (data-plane) | **Yes (M3 CLI on Linux 5.13+; M4 JVM on Linux 5.13+)** | M2 does not isolate JNI/FFM memory corruption or Java ACE; `PortalIsolatedLauncherService` retains ABI v8+. |
| Post-compromise local privilege escalation (`sudo`/`pkexec`/kernel LPE) | Post-RCE breakout | **Yes (M1/M2/M4)** | **Yes (M1–M4)** | `PR_SET_NO_NEW_PRIVS` + Seccomp LPE denylist (`io_uring`, `bpf`, `userfaultfd`, `keyctl`, `mount`). |

### 3.2 Attacks Mazewall Cannot Prevent

1. **Authorized-channel L7 exfiltration:** Microsoft 365 Copilot "EchoLeak" (`CVE-2025-32711`), GitHub Copilot "CamoLeak" — data leaves through legitimate HTTPS/Markdown/Teams/GitHub/Slack APIs.
2. **Stdout-mediated Lethal Trifecta across tools:** Isolating Tool A with `DenyAll` does not stop it from returning private + untrusted content over stdout JSON-RPC into the LLM context, where Tool B completes exfiltration over an authorized HTTP/SaaS channel.
3. **Semantic API, database, and vector-store abuse:** Spring AI `CVE-2026-59415` (`TypesenseVectorStore` injection), LangGraph `CVE-2025-67644` (checkpoint SQLi), or authorized `deleteRecord()` / `issueRefund()` calls over existing JDBC/HTTP pools.
4. **Cross-tenant RAG, cache, or OAuth leaks:** Spring AI `CVE-2026-59417` (Redis Semantic Cache cross-user disclosure) or over-scoped JWTs.
5. **Multi-tenant hostile LLM-generated code ("code interpreter"):** M2 shares the JVM heap; M3 shares the host Linux kernel and lacks v1 CPU/RAM/PID quotas (trivial fork bomb or pod OOM). Firecracker microVMs / gVisor own this space.
6. **Production SSRF & workspace poisoning:** Experimental `USER_NOTIF` `connect()` supervision is unqualified and Loom/pool-unsafe ([usernotif-liveness.md](../../architecture/usernotif-liveness.md)), `AllowTcpConnect` allows `169.254.169.254` on permitted ports, and write access to a repo still lets a hijacked coding tool poison `.git/hooks` or `build.gradle.kts`.

## 4. Comparison Against OWASP Top 10 & the Lethal Trifecta

### 4.1 OWASP Top 10 for Agentic Applications (2026: `ASI01`–`ASI10`)

| ID | Threat | Shipped Today | Post-Track-1 (`MazewallProcess`) | Honest Boundary |
|---|---|---|---|---|
| **ASI01** | Agent Goal Hijack | Indirect only | Indirect only | Cannot stop prompt hijack; bounds OS damage only without L7 exfil/mutation tools. |
| **ASI02** | Tool Misuse & Exploitation | Narrow (M1 `NO_EXEC`, M2 VFS) | Moderate (OS/CLI/VFS) / None (API/DB/SaaS) | Stops VFS traversal and child shell-outs; blind to SQLi, vector injection, HTTP SSRF, and SaaS API abuse. |
| **ASI03** | Identity & Privilege Abuse | Minimal (`no_new_privs`; M4 5.13+) | Partial (Host env/OS creds) | Strips host env and blocks `~/.aws`/`~/.ssh`/`/proc/{parent}`; blind to OAuth/IAM/JWT and M2 heap. |
| **ASI04** | Agentic Supply Chain | Minimal (M1; M4 5.13+) | Moderate (Local `stdio` MCP/CLIs) / None (Remote/Models) | Confines offline local binaries; cannot stop stdout tool poisoning or remote MCP servers. |
| **ASI05** | Unexpected Code Execution (RCE) | Strong (M1 unintended RCE) / None (Interpreters) | Strong (Unintended RCE) / Partial (Single-tenant CLI) / Unsuitable (Multi-tenant) | M1 stops `execve` unless disabled for M3; M3 lacks KVM and v1 cgroups for multi-tenant code interpreters. |
| **ASI06** | Memory & Context Poisoning | None | None | Vector DBs, Redis caches, and history stores mutate over authorized APIs. |
| **ASI07** | Insecure Inter-Agent Comms | None | None | Requires mTLS, message signing, and schema validation. |
| **ASI08** | Cascading Failures | Minimal (Local limits) | Minimal (Timeouts only; no M3 cgroups) | Cannot stop cross-service cascades, retry storms, or token loops. |
| **ASI09** | Human-Agent Trust Exploitation | None | None | Pure approval-UX / provenance problem. |
| **ASI10** | Rogue Agents | Minimal (M1) | Partial (OS floor + PGID kill) | Caps offline OS blast radius; authorized L7 API actions pass unimpeded. |

### 4.2 OWASP Top 10 for LLM Applications (2025: `LLM01`–`LLM10`) & Lethal Trifecta

| ID | Threat | Coverage | Honest Boundary |
|---|---|---|---|
| **LLM01** | Prompt Injection | Indirect (OS blast-radius) | Token-stream attack; Mazewall never inspects prompts. |
| **LLM02** | Sensitive Info Disclosure | Partial (Host OS files & child env) | Blind to RAG, semantic caches (`CVE-2026-59417`), weights, and M2 heap. |
| **LLM03** | Supply Chain | Partial (Local binaries/JVM parsers) | Blind to poisoned weights, datasets, prompts, and remote endpoints. |
| **LLM04** | Data & Model Poisoning | None | Outside OS syscalls. |
| **LLM05** | Improper Output Handling | Moderate (OS `execve`/VFS) / None (Web/DB) | Stops OS sinks; blind to XSS, SQLi, SSRF, and Markdown exfil. |
| **LLM06** | Excessive Agency | Partial (OS agency) / None (API agency) | Scopes subprocess OS authority; blind to granted SaaS/DB permissions. |
| **LLM07–09** | System Prompt Leakage / Embeddings / Misinformation | None | Entirely outside OS layer. |
| **LLM10** | Unbounded Consumption | Minimal | Portals have cgroups v2 (Linux 5.13+); zero token/API caps and no v1 M3 cgroups. |

**Lethal Trifecta (Private Data + Untrusted Content + External Comms):** Mazewall enforces Meta's "Rule of Two" **inside a single offline tool boundary** (`DenyAll` strips Leg 3 from workspace/parser tools), but does **not** enforce it at whole-agent level if stdout feeds into an orchestrator with an authorized L7 communication tool.

## 5. Competitive Landscape

| Alternative | Beats Mazewall On | Mazewall Beats It On |
|---|---|---|
| **Firecracker MicroVMs** (E2B, Modal, Fly Sprites, Kata) & **gVisor** | Hardware/user-kernel isolation, full CPU/RAM/PID cgroups, network namespaces, egress gateways. Owns multi-tenant untrusted LLM code execution. | Needs KVM, separate `RuntimeClass`, or external SaaS + 100–800 ms startup. `MazewallProcess` runs inline inside an existing pod in <1 ms with zero extra infra. |
| **Anthropic `@anthropic-ai/sandbox-runtime` / `bwrap` + Seatbelt** | Works on macOS + Linux with a built-in HTTP/SOCKS allowlist proxy. Owns developer-laptop coding agents. | Requires `CLONE_NEWUSER` (blocked on hardened EKS/GKE and Ubuntu 24.04 AppArmor) and Node/CLI wrappers. `MazewallProcess` needs zero `CLONE_NEWUSER` and zero native binaries. |
| **Plain Java Validation + Distroless Container + Envoy / NetworkPolicy** | Portable across macOS/Windows/Linux and JDK 17/21, zero K8s custom seccomp profile friction, handles L7 egress/authz. Beats M2 on `CVE-2026-41863`. | Cannot enforce kernel boundaries inside a pod that must bundle native CLI tools (`git`, `python3`, `pdftotext`, `ffmpeg`, `ripgrep`) without Docker-in-Docker. |
| **Remote Streamable HTTP MCP Pods** | Pod-level UID/cgroup/NetworkPolicy isolation; fast becoming the enterprise K8s default over local `stdio` MCP. | Adds network hops and extra deployments for ephemeral per-request CLI utilities. |

## 6. Rejected Design Traps & Demand-Gated Upgrades

1. **Rejected — `prlimit64` / `setrlimit` quotas in `MazewallProcess` v1:** `rlimits` live in process-wide `signal_struct->rlim` (pre-`posix_spawn` mutates the host JVM; post-spawn has a TOCTOU race and misses grandchildren); `RLIMIT_NPROC` is per real UID (counts all 30–300+ host JVM threads and causes host self-DoS); `RLIMIT_AS` caps virtual reservations (crashes V8/Node, Go, JVM, Rust); `RLIMIT_RSS` is ignored on Linux. Real resource quotas require **cgroup v2** ([PortalCgroupController.kt](../../../portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalCgroupController.kt)) or an outer container/VM.
2. **Rejected — DIY Java L7 HTTP/CONNECT proxy recipe:** Rolling sample proxy code invites DNS rebinding, IPv4-mapped IPv6 SSRF, and request smuggling CVEs. Also, permitting `socket(AF_UNIX)` on Linux 6.12–7.0 (ABI v6–v8) to reach a host pathname socket still exposes DAC-accessible `/var/run/docker.sock` or `ssh-agent` (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` only isolates abstract sockets). Use `DenyAll` + host-mediated fetch, or an audited external proxy (Envoy/Squid) paired with outer firewall/`NetworkPolicy`.
3. **Rejected — `CVE-2026-41863` as flagship AI demo & premature AI adapter modules:** Pitching a Linux-only JDK 25 kernel sandbox for a 2-line `Path.resolve` fix weakens credibility, and shipping Spring AI / MCP Maven modules before Maven Central repeats `:integrations:koog` churn.
4. **Track 2 status recorded in [IDEAS.md](../../plans/IDEAS.md):** `MazewallProcess`, `SealedProcessSpawner` (opt-in Tier 1 `NO_EXEC_HOTSPOT` coexistence), `ProcessNetworkPolicy.PreConnectedProxy` (pre-connected `socketpair` proxy FD), Pre-Exec Landlock Inheritance (lowering direct `:portals` from Linux 7.0+ to Linux 5.13+), and codegen-free `RawPortal` are **Shipped Experimental**. Subprocess Substrate Profiling (`SUBPROCESS_USER_NOTIF` for static binary dependencies only) remains demand-gated.
