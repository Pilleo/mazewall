---
layout: default
---
# mazewall — Behavioral Sandboxing for JVM Applications

**Developer preview for Linux x86-64 and HotSpot JDK 25.**

Try process lockdown with Enforcer and synchronous test profiling with Profiler.
Start with the [local snapshot setup](https://github.com/Pilleo/mazewall/blob/master/GETTING_STARTED.md#installation)
and [choose a boundary for your operation](https://github.com/Pilleo/mazewall/blob/master/README.md#choose-a-boundary-for-your-operation).

The articles also cover experimental per-thread sandboxing and Landlock.

## Try in 60 Seconds: Dependency & Container X-Ray (Any OS)

Inspect OS capabilities of JARs, OCI/Docker images, and Maven Central libraries
offline on macOS, Linux, or Windows (release archives, JBang, and GHCR ship on
tagged `v*` releases; from source, run `./gradlew :sbob:cli:cliJlinkImage`):

```bash
sbob xray build/libs/app.jar --html-out xray.html
sbob xray-compare --gav com.fasterxml.jackson.core:jackson-databind:2.18.2 --gav com.google.code.gson:gson:2.11.0 --html-out compare.html
sbob xray-diff before.jar after.jar --fail-on-escalation --html-out diff.html
```

Read the [SBoB Dependency X-Ray Guide](guides/sbob-xray.html) for readiness
pills (`R0`–`R6`), pre-build manifests (`--pom`, `--gradle-lockfile`, `--sbom`),
CycloneDX export, advisory policy snippets, CI gating, and exit codes, or browse the
[live comparison showcase](showcase/index.html).

## Read the Article Series

1. **[Prologue: The History of Linux Trust Issues (And Why You Should Develop Them Too)](presentation/article0a-history.html)**  
   How OS boundaries evolved from 2005 to 2021, why thread isolation failed in C++, and how managed runtimes change the rules.

2. **[Part 1: Do You Really Know What Your App Is Doing at Runtime?](presentation/article1-threat-model.html)**  
   The threat model, SBoB concept, and why container-level profiles aren't enough.

3. **[Part 2: Let Your Code Build Its Own Sandbox](presentation/article2-profiler.html)**  
   Dynamic profiling: how to observe a workload and auto-generate its minimal policy.

4. **[Part 3: Thread-Scoped Containment Mechanics](presentation/article3-enforcement.html)**  
   FFM native bindings, errno safety races, Loom virtual thread carrier poisoning, GC safepoint whitelists.

5. **[Part 4: Exploit Scenarios & Kernel Blocking](presentation/article4-attacks.html)**  
   Log4Shell, fileless malware, JIT executable memory, and `io_uring` evasions — tested against mazewall.

6. **[Part 5: Ahead-of-Time SBoB with GraalVM](presentation/article5-graalvm.html)**  
   How AOT compilation changes the security picture and removes JIT runtime noise.

7. **[Part 6: Beyond the Thread — Isolates, WebAssembly, and Tooling](presentation/article6-isolates.html)**  
   Heap-level isolation via GraalVM Isolates, instruction-level isolation via WebAssembly, and the developer tooling roadmap.

---

## Repository

- **Source & Quick Start:** [github.com/Pilleo/mazewall](https://github.com/Pilleo/mazewall)
- **Design Docs:** [SBoB Dependency X-Ray](guides/sbob-xray.html) | [Process Portals](architecture/portals.html) | [Portal Service Isolation](guides/portal-service-isolation.html) | [SBoB for Spring Boot](guides/sbob-spring-boot.html) | [Testing with Mazewall](guides/testing-with-mazewall.html) | [ADR-007: Library Capability Summaries](decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.html) | [Enforcer BPF](architecture/enforcer-bpf.html) | [Security Model](architecture/security-model.html) | [Architecture Overview](architecture/overview.html) | [Roadmap](plans/ROADMAP.html) | [Documentation Standards](architecture/documentation-standards.html)
