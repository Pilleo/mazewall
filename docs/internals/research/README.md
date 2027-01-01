# Research notes

Research records observations and open questions; individual notes state their
status and evidence limits.

| Note | Subject |
| --- | --- |
| [AI agent threat coverage and strategy](ai-agent-threat-coverage-and-strategy.md) | OWASP Agentic (2026) and LLM (2025) mapping, CVE analysis, competitive landscape, and roadmap recommendations; analysis only |
| [HotSpot SBOB coverage and performance](hotspot-sbob-coverage-and-performance.md) | Measured attribution, coverage dimensions and future OTel/Gadget optimization candidates; analysis only |
| [BPF upstream validation](bpf-upstream-validation.md) | Pinned Go/C/Rust comparisons, fragment and oracle gaps, reusable verdict corpora and kernel conformance cases; proposed follow-ups |
| [BPF assembly and JIT](bpf-assembly-and-jit.md) | BPF research |
| [GraalVM reachability and CFI](graalvm-reachability-and-cfi.md) | Reachability and control-flow integrity (see also [GraalVM Native Image SBoB Architecture](../../architecture/proposal-sbob-graalvm-native.md)) |
| [JVM safepoints and deadlocks](jvm-safepoints-and-deadlocks.md) | JVM coordination research |
| [JVM syscall floor](jvm-syscall-floor-research.md) | Invariant syscall requirements and open problems |
| [Syscall-floor implementation findings](jvm-syscall-floor-implementation-findings.md) | Implementation pitfalls and lessons |
| [Kernel-drift watch](kernel-drift-watch.md) | Kernel compatibility research |
| [TestProfiler target strategy, Security Oracles & blind-spot routing](testing-profiler-target-strategy.md) | Verified external bug classes, `io_uring`/`mmap`/futex observability ceilings, peer tool routing, 5-oracle `KernelHound` security-hunting guide, and Tiers 3–8 CWE summary |
| [OSS bug-hunt findings (Tier 1 & Tier 2) & Tier 3 plan](oss-bug-hunt-findings-tier1-tier2.md) | Live-reproduced Tier 1/Tier 2 OSS bugs, JFR blind spots, `:sbob:core` X-Ray matrix, severity triage, with-vs-without Mazewall proof, and ranked Tier 3 test plan |
| [OSS bug-hunt findings (Tier 3: Targets 1–8 & X-Ray)](oss-bug-hunt-findings-tier3.md) | Live-reproduced Tier 3 OSS bugs across Targets 1–8, clean passes, 14-JAR `:sbob:core` X-Ray matrix (incl. `kafka-clients` coordinate hijack), severity triage, and `2/2` zero-Mazewall comparison |
| [OSS bug-hunt findings (Tier 4: Targets 1–9 & X-Ray)](oss-bug-hunt-findings-tier4.md) | Live-reproduced Tier 4 OSS bugs across Targets 1–9 (incl. unfiled `junixsocket` socketpair leak, `amqp-client` close resurrection, `nuprocess` orphan & `EPOLL_CLOEXEC`), 10-JAR `:sbob:core` X-Ray matrix, severity triage, and `2/2` zero-Mazewall comparison |
| [OSS bug-hunt findings (Tier 5: Spring AI 2.1.1, MCP & X-Ray)](oss-bug-hunt-findings-tier5.md) | Live-reproduced Tier 5 findings across Spring AI `2.1.1`, `mcp-spring-webflux:2.1.1` / `mcp-core:2.2.1`, Netty Epoll, ONNX/DJL/JNA, 124-JAR `:sbob:core` X-Ray scan at `-Xmx512m`, zero-Mazewall comparison, and merged PR #1042/#1043 verification results |
| [OSS bug-hunt findings (Tier 6: RocksDB JNI, Vert.x 5, Testcontainers, Arrow, Netty `io_uring`, native libs & X-Ray)](oss-bug-hunt-findings-tier6.md) | Live-reproduced `2/2` Tier 6 findings with graduated zero-`@OptIn` `dev.mazewall:kernelhound` across RocksDB `11.14.0`, Vert.x `5.2.5`, Testcontainers `2.0.5`/`docker-java` `3.7.1`, Arrow `20.0.0`, live Netty `4.2.22.Final` `io_uring`/Epoll, JNA `5.19.1`/`lz4-java`/`brotli4j`, 62-JAR `-Xmx512m` X-Ray scan, zero-Mazewall repros, and read-only upstream audit |
| [OSS bug-hunt findings (Tier 7: Subprocess/PTY, SSHD, LMDB/MVStore, R2DBC, PDFBox/Tika/BoringSSL, Ktor/Jetty & X-Ray)](oss-bug-hunt-findings-tier7.md) | Live-reproduced `2/2` Tier 7 security-focused findings with PR `#1051` executable-`mmap` proof across `pty4j`/`commons-exec`/`zt-exec`, SSHD `2.21.0`, `lmdbjava`/`h2-mvstore`, `r2dbc-pool`/`r2dbc-postgresql`, `pdfbox`/`tika-core`/`netty-tcnative-boringssl`, `ktor-client-cio`/`jetty-client`, 91-JAR `-Xmx512m` X-Ray scan, zero-Mazewall repros, and read-only upstream audit |
| [OSS bug-hunt findings (Tier 8: Pool Abuse, MQTT/ZeroMQ/NATS, HTML/PDF/XML/Office, Archives, OSHI/FTP/SSH & X-Ray)](oss-bug-hunt-findings-tier8.md) | Live-reproduced `2/2` Tier 8 findings with PR `#1054` live proof across `commons-dbcp2`/`tomcat-jdbc`, `hivemq-mqtt-client`/`jeromq`/`jnats`, `flying-saucer`/`openhtmltopdf`/`batik`/`fop`/`poi-ooxml`, `commons-compress`/`zip4j`/`zt-zip`/`plexus-archiver`, `oshi-core`/`commons-net`/`jsch`/`sshj`, 89-JAR `-Xmx512m` X-Ray scan, zero-Mazewall repros, and read-only upstream audit |
