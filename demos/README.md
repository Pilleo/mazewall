# JUnit feature tour

## Choose one independent example

Use JDK 25 on Linux with the required Seccomp/Landlock permissions. No Clang or
native C toolchain is required for `:profiler` or `:demos:cli-demo` (only the
opt-in `-PincludeJvmtiEbpfProfiler=true` module compiles BTF with Clang). Each native
entry point launches a fresh JVM and fails if required support is unavailable.
These examples create owned synthetic fixtures, not arbitrary operator files.

| Example | Start with | What to copy |
|---|---|---|
| Core, no framework | `./gradlew :demos:cli-demo:runWorkspaceExample --console=plain` | [WorkspaceExample](cli-demo/src/main/kotlin/demo/WorkspaceExample.kt): explicit baseline, fixed workspace grant and synchronous owned call |
| Subprocess sandbox (experimental) | `./gradlew :demos:cli-demo:runSubprocessWedgeExample --console=plain` | [SubprocessWedgeExample](cli-demo/src/main/kotlin/demo/SubprocessWedgeExample.kt): `MazewallProcess` confining an external binary without `CLONE_NEWUSER` or host `NO_EXEC` |
| Kernel-level testing profiler (experimental) | `./gradlew :demos:cli-demo:runConcurrencyRaceExample --console=plain` | [ConcurrencyRaceExample](cli-demo/src/main/kotlin/demo/ConcurrencyRaceExample.kt): `TestProfiler` reproducing 5/5 lost updates via `SyscallBarrier`, catching FFM `usleep` on a carrier, and catching leaked/orphaned I/O (see [Testing with Mazewall](../docs/guides/testing-with-mazewall.md)) |
| Tricky OS-boundary testing (experimental) | `./gradlew :demos:cli-demo:runTrickyKernelTestingExample --console=plain` | [TrickyKernelTestingExample](cli-demo/src/main/kotlin/demo/TrickyKernelTestingExample.kt): unbound 15-char event-loop blocking (`reactor-http-ep`) + `allowBlockingCallsInside`, FFM `pthread_mutex_lock` `assertContentionBudget`, `sendfile`/`mmap` blind-spot guards, and atomic writer `-ENOSPC` crash consistency (see [Testing with Mazewall](../docs/guides/testing-with-mazewall.md)) |
| SBoB blind-spot & Portal escape testing (experimental) | `./gradlew :demos:cli-demo:runSbobAndPortalKernelTestingExample --console=plain` | [SbobAndPortalKernelTestingExample](cli-demo/src/main/kotlin/demo/SbobAndPortalKernelTestingExample.kt): `SbobTestProfiler.captureAndReconcile` catching an unwaived FFM `openat` blind spot and `PortalTestProfiler.assertWorkerIoBoundary` catching swallowed-`IOException` `/etc/hosts` and sibling escapes (see [Testing with Mazewall](../docs/guides/testing-with-mazewall.md)) |
| Cross-module Wave 5 synergies (experimental) | `./gradlew :demos:cli-demo:runCrossModuleSynergyTestingExample --console=plain` | [CrossModuleSynergyTestingExample](cli-demo/src/main/kotlin/demo/CrossModuleSynergyTestingExample.kt): `withBarrierControlVoid` + `connectFromStack`/`socketWriteFromStack` mid-syscall cancel FD leaks, descendant subprocess read/orphan detection, and Portals v5 two-domain `@PortalCallback` / `@PortalHandle` checks (see [Testing with Mazewall](../docs/guides/testing-with-mazewall.md)) |
| Real JDBC + Spring `TestProfiler` (experimental) | `./gradlew :demos:vulnerable-web-app:test --tests '*JdbcTestProfilerExampleTest' --console=plain` | [JdbcTestProfilerExampleTest](vulnerable-web-app/src/test/kotlin/demo/vulnapp/JdbcTestProfilerExampleTest.kt): HikariCP + Spring `TransactionTemplate` + H2 TCP verifying clean/dirty TX, shared `Connection`, 5/5 lost updates via `SyscallMatchers.socketWriteFromStack(...)` + `FIFO_STAGGERED`, `PROPAGATION_REQUIRES_NEW` `maxActiveDbSockets(1)`, sequential pool reuse, `withFault(ECONNRESET)` retry hygiene, and pool-size-1 timeout diagnostics (see [Testing with Mazewall](../docs/guides/testing-with-mazewall.md)) |
| Portal document parser (JDK-only) | `./gradlew :demos:portal-document-parser:check --console=plain` | [Portal document parser](portal-document-parser/README.md): plain JDK `HttpServer` isolating `ImageIO` parsing with `Portals.isolate`, `PortalBlob`, and `PortalScratchPolicy.EphemeralDir` |
| Live Corridor (zero-eBPF Lock → Seed → Plan → Seal) | `./gradlew :demos:live-corridor-demo:runLiveCorridorWalkthrough --console=plain` | [Live Corridor demo](live-corridor-demo/README.md): zero-eBPF Lock → Seed → Plan → Seal walkthrough with Architecture B native enforcement (`clang++` compiles the native `.so` for this demo) |
| Agent compartments | `./gradlew :demos:agent-sandbox-demo:presentationTest --console=plain` | [Agent guide](agent-sandbox-demo/README.md): synthetic `MockAttackLlm` calls blocked by Landlock, Seccomp, and `USER_NOTIF` stack checks |
| Spring, no agent | [Independent Spring quickstart](spring-boot-sandbox/README.md#start-here-ordinary-report-generation) | Ordinary report code, retained transaction advice and explicitly approved finished-JAR binding |
| Spring HTTP API | [Reviewed report HTTP API](spring-report-api/README.md) | Spring Security, H2 JDBC rollback/commit, owned platform workers, and Process Portal boundaries |
| K8s + Kubescape SBoB | [K8s Spring Boot SBoB demo](k8s-sbob-kubescape-demo/README.md) | Helm v3 `restricted` Pod → `mw-jvm-enricher` → native `ContainerProfile` CRD YAML → `sbob reconcile` non-governing draft |
| Web CVE matrix | [Vulnerable web app guide](vulnerable-web-app/README.md) | Profile-first web comparison (`admin`, `upload`, `zip-slip`, `ssrf`, `sqli` limit) |

The core command demonstrates an approved read, a real denied sibling open, an
unaffected host and physical cleanup; the Spring quickstart explicitly stages local
publications and uses external **known-fixture** review. It is not a hidden production
approval service. Read its prerequisites before copying a command.

Each owning README includes expected observations and one guided modification.
Keep the policy fixed when trying a forbidden path; do not widen it to make the
exercise pass. Thread containment does not isolate shared heap, helper executors
or already-open descriptors. The Spring example remains non-web and does not advertise Security linkage.

## Inspect the complete feature tour

Open the tests in your IDE, read the input and assertions, and run one example at a
time. Each case creates its own fixtures and runs permanent native restrictions in
an owned fresh JVM; teaching order does not create test dependencies.

| Stage | Test source | Question answered |
|---|---|---|
| 01 | [EnforcementPresentationTest](cli-demo/src/test/kotlin/demo/EnforcementPresentationTest.kt) | What can unrestricted input do, and how do syscall/path contracts narrow it? |
| 02 | [ProfilePresentationTest](cli-demo/src/test/kotlin/demo/ProfilePresentationTest.kt) | How do I discover a candidate, and when must I refuse to enforce it? |
| 03 | [OwnedRuntimePresentationTest](cli-demo/src/test/kotlin/demo/OwnedRuntimePresentationTest.kt) | How do virtual callers, context, admission, cancellation and physical cleanup fit? |
| 04 | [AgentPresentationTest](agent-sandbox-demo/src/test/kotlin/dev/mazewall/demo/agent/AgentPresentationTest.kt) | How can an approved analysis tool use a capability while another tool is denied? |
| 05 | [BootPresentationTest](spring-boot-sandbox/src/test/java/demo/boot/BootPresentationTest.java) | How does a finished Boot singleton retain review, real JDBC and lifecycle semantics? |
| 06 | [ReportHttpTest](spring-report-api/src/test/java/demo/report/ReportHttpTest.java) | How does a reviewed HTTP API combine Security, H2 transactions, and Process Portal workers? |
| 07 | [SpringSecurityPresentationTest](../tests/consumers/spring-jdbc/src/test/java/consumer/spring/SpringSecurityPresentationTest.java) | How do principal restoration and post-authorization SQL rollback work? |
| 08 | [WebPresentationTest](vulnerable-web-app/src/test/kotlin/demo/vulnapp/WebPresentationTest.kt) | What does the existing real web service comparison actually prove? |
| 09 | [TestingProfilerPresentationTest](cli-demo/src/test/kotlin/demo/TestingProfilerPresentationTest.kt) | `09.1`: check-then-act races, FFM carrier stalls, orphaned async I/O; `09.2`: unbound 15-char event-loop blocking, FFM `pthread_mutex_lock` contention, `sendfile`/`mmap` blind spots, and `-ENOSPC` crash consistency; `09.3`: SBoB static blind-spot reconciliation (FFM `openat`) and Portal worker swallowed-`IOException` escapes; `09.4`: `BarrierControl` mid-syscall cancel FD leaks, descendant subprocess read/orphan detection, and Portals v5 two-domain `@PortalCallback` / `@PortalHandle` checks |

Use JDK25 on Linux with supported Seccomp/Landlock. Native prerequisites fail these
showcase tests rather than silently skipping. Prepare dependencies/artifacts before
offline rehearsal. The test output names observed vs inferred evidence; a green
test proves its stated assertions, not universal arbitrary-code containment.

```bash
./gradlew presentationTest --console=plain
./gradlew :demos:cli-demo:presentationTest --tests '*OwnedRuntimePresentationTest' --console=plain
./gradlew :demos:agent-sandbox-demo:presentationTest --console=plain
```

The root task orders the included CLI → agent modules. Finished Boot and Security retain
independent published-only consumer builds. Web is a separate optional task. See the
[presenter guide](../docs/presentation/PRESENTER_GUIDE.md) for exact commands and limits.
There is no additional shell presentation launcher or model-account requirement.
