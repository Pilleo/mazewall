# mazewall

[![CI](https://github.com/Pilleo/mazewall/actions/workflows/ci.yml/badge.svg)](https://github.com/Pilleo/mazewall/actions/workflows/ci.yml)

**Kernel-enforced process lockdown and developer-side workload profiling for Linux JVMs.**

The first developer preview targets `0.1.0-alpha.1` on Linux x86-64 with
HotSpot JDK 25. Build the current snapshots locally to try the quickstarts.
See the [preview scope and compatibility policy](STABILITY.md).

## Choose a boundary for your operation

| What the operation needs | Use |
|---|---|
| A trusted synchronous parser handles an uploaded file and should only read approved paths. You control its dependencies and can keep all of its work on the same platform thread. | Use an owned Enforcer worker. Prepare an `InProcessDomain` with the required policy and limits, then invoke it through `domain.call(...)`. Keep the JVM-safe process baseline. See the [owned worker walkthrough](enforcer/README.md#owned-synchronous-workers). |
| You need to run an untrusted or external native CLI binary / `stdio` tool (without `CLONE_NEWUSER`) with restricted filesystem, `/proc`, environment, and L4 TCP ports. | Use [`MazewallProcess`](enforcer/README.md#confining-external-subprocesses-mazewallprocess-experimental) (`@MazewallExperimental`, returns `AutoCloseable` `SandboxedProcess`). Confines the child on an unrestricted ephemeral spawner without contaminating host threads; for pre-lockdown catalog coexistence with `ProcessLockdown`, use `SealedProcessSpawner` with `ArgSlot.bind`. |
| A document-processing plugin needs a separate address space and OS identity to keep host credentials out of reach. | Use a process Portal: direct `PortalRuntime.builder(...)` or codegen-free `RawPortal.builder(...)` with `PortalClasspath` runs on **Linux 5.13+** (Landlock ABI v1+). For dedicated OS UID/GID + namespace isolation, use the optional **Linux 7.0+ / ABI v8** root daemon ([dedicated-identity deployment](docs/guides/portal-service-isolation.md#dedicated-identity-launcher-preview)). |
| You need to learn which files or syscalls a trusted workload uses before writing a policy. | Profile representative runs in a disposable test JVM. Review coverage and warnings, then independently review and test the policy before enforcement. See the [Profiler quickstart](#quickstart-profile-a-workload-in-tests). |
| A Spring Boot 4.2+ AOT application needs an offline, sealed static capability ceiling with `-javaagent` Stage K0 + Stage K1 ratchet and explicit scoped enclaves. | Use the `dev.mazewall.sbob` Gradle plugin, `:sbob:agent`, and `:sbob:spring-boot`. See the [SBoB for Spring Boot guide](docs/guides/sbob-spring-boot.md). |
| You want CI tests to catch leaked HTTP/gRPC calls, synchronous dual-writes, or 2nd HikariCP sockets inside DB transactions. | Use [`ScopedProfiler`](#quickstart-verify-transaction-tcp-io-scopedbillofbehavior) (`ScopedProfiler.capture`, graduated core; `@MazewallExperimental` applies only to optional `SbobKernelHound`/`PortalKernelHound`). Zero `-javaagent`; works under container `RuntimeDefault` seccomp. |
| You want CI tests to catch external I/O, DNS/disk leaks, native carrier stalls (FFM/JNI), orphaned async writes, check-then-act races, or hidden C++/lock `futex` contention. | Use [`KernelHound`](docs/guides/testing-with-mazewall.md) (Layer 2 `seccomp_unotify`). See the [Testing with Mazewall guide](docs/guides/testing-with-mazewall.md). |
| You want to inspect what OS capabilities JARs, class directories, rootfs trees, or OCI/Docker images can invoke — compare candidate libraries side by side, or block capability escalations in CI PRs — completely offline on any OS. | Use the [SBoB X-Ray guide](docs/guides/sbob-xray.md) and [60-second X-Ray quickstart](#quickstart-audit-a-jar-image-or-maven-library-in-60-seconds-sbob-xray) (`sbob xray app.jar`, `--sarif-out`, `--gav` comparison, `sbob xray-diff`, Gradle `xraySbob` / `xrayDiffSbob` / `xrayCompareSbob` / `xrayAggregate`, Maven `sbob-maven-plugin`, and turnkey [`.github/actions/sbob-xray/action.yml`](.github/actions/sbob-xray/action.yml)). |

Owned workers share the host heap and the process descriptor table. Landlock
can deny opening a path while a descriptor opened earlier still grants access.
Work sent to an unrelated executor uses that executor's restrictions. The process
baseline applies across threads and still allows resources outside its rules.
The native tests show both a [preopened descriptor remaining usable](enforcer/src/integrationTest/kotlin/dev/mazewall/PreparedOperationNativeTest.kt)
and an [independent executor reading a path denied to the contained worker](enforcer/src/integrationTest/kotlin/dev/mazewall/enforcer/api/execution/OwnedIndependentHelperNativeTest.kt).
A Portal gives the worker its own address space. For direct child launch,
require a strict profile when the child needs a fresh environment. The startup
and replacement paths must stay eligible under the
[Portal launch rules](docs/architecture/portals.md#architecture).
Review what the worker receives at startup and in each call, and validate
replies before using them in the host.

## Quickstart: Audit a JAR, image, or Maven library in 60 seconds (`sbob xray`)

Run offline capability X-Rays on **macOS, Linux, or Windows** with zero code
changes, no `-javaagent`, and no Linux kernel requirements. Release archives
(`sbob-cli-<version>-<os>-<arch>.tar.gz` / `.zip`), `jbang sbob@Pilleo/mazewall`,
and `ghcr.io/pilleo/mazewall/sbob` ship on tagged releases (`v*`); from source, build
`./gradlew :sbob:cli:cliJlinkImage`.

```bash
# Scan a Spring Boot / Quarkus fast-jar or OCI/Docker image (incl. .tar.zst layers)
sbob xray build/libs/app.jar --html-out xray.html --sarif-out xray.sarif

# Compare Maven Central candidates side by side (transitive compile + runtime closure)
sbob xray-compare \
  --gav com.fasterxml.jackson.core:jackson-databind:2.18.2 \
  --gav com.google.code.gson:gson:2.11.0 \
  --html-out compare.html

# Diff two versions and fail CI (exit 14) on capability escalation
sbob xray-diff before.jar after.jar --fail-on-escalation --html-out diff.html
```

See the [SBoB X-Ray guide](docs/guides/sbob-xray.md) and [live comparison showcase](docs/showcase/index.md) for the guarantee banner,
clickable `R0`–`R6` readiness pills, `--classpath-file`, pre-build manifest scanning (`--pom`, `--gradle-lockfile`, `--sbom`),
CycloneDX 1.5 export (`--cyclonedx-out`), `--maven-repo` privacy behavior,
`xray-policy.yaml` (plus ready-to-paste escalation snippets), the turnkey `auto-diff` GitHub Action (SHA-256-verified auto-download,
SARIF upload, sticky PR comments), Gradle tasks (`xraySbob`, `xrayDiffSbob`,
`xrayCompareSbob`, `xrayAggregate`), the JDK 17+ `sbob-maven-plugin` (incl. `xray-aggregate`), and exit codes.

## Quickstart: Process-wide lockdown

[Build and add Enforcer](GETTING_STARTED.md#installation), then call
`ProcessLockdown.install` on a platform thread during trusted startup. Finish
required child-process startup before installing the filter. Enable native access
with `--enable-native-access=ALL-UNNAMED` when using the classpath.

```java
import dev.mazewall.enforcer.api.ProcessLockdown;

public final class ServiceBootstrap {
    public static void main(String[] args) {
        var receipt = ProcessLockdown.install(ProcessLockdown.Preset.MAZEWALL);
        // Or customize with ProcessLockdown.builder(ProcessLockdown.Preset.MAZEWALL)
        //   .blockIoUring()
        //   .install();
    }
}
```

`ProcessLockdown` provides **3** presets: `Preset.MAZEWALL` (recommended), `Preset.ELASTICSEARCH`, and `Preset.OPENSEARCH`. See the packaged preview verification project in [`tests/consumers/preview/`](tests/consumers/preview/build.gradle).

After successful installation, the kernel denies external program execution
on existing and future threads. The filter is irreversible. Abort startup if
installation throws. The filter leaves authorized file and network access,
already-running child processes, and open descriptors in place. See the
[Enforcer guide](enforcer/README.md#process-wide-lockdown-at-startup) and
[threat model](docs/architecture/security-model.md). Modern Docker, `containerd >= 1.6`,
and CRI-O/Podman default seccomp profiles permit `seccomp`, `landlock_*`, and
`close_range`; an explicit `Localhost` seccomp profile is needed only on older
runtimes (`containerd < 1.6`/`< 1.5`) or hardened/custom profiles that restrict
them (see [threat model](docs/architecture/security-model.md)).

## Quickstart: Confine an external subprocess (`MazewallProcess`, experimental)

Confine an external OS binary under Landlock (filesystem + TCP port rules),
a Seccomp denylist, and a scrubbed environment, even inside unprivileged containers
where `CLONE_NEWUSER` is disabled. Enable native access with
`--enable-native-access=ALL-UNNAMED` (classpath) or
`--enable-native-access=dev.mazewall.platform` (`--module-path`).

```java
import dev.mazewall.enforcer.api.MazewallProcess;
import dev.mazewall.enforcer.api.ProcAccess;
import dev.mazewall.enforcer.api.ProcessNetworkPolicy;
import dev.mazewall.enforcer.api.SandboxedProcess;
import java.nio.file.Path;
import java.time.Duration;

try (SandboxedProcess process = MazewallProcess.builder(Path.of("/bin/cat"), "/work/input.txt")
    .allowReadOnly(Path.of("/work"))
    .networkPolicy(ProcessNetworkPolicy.denyAll())
    .procAccess(ProcAccess.NONE)
    .start()) {
    int exitCode = process.runAndWait(Duration.ofSeconds(5));
}
```

In Kotlin, opt in explicitly with `@OptIn(MazewallExperimental::class)`:

<!-- consumer: readme-subprocess -->
```kotlin
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import java.nio.file.Path
import java.time.Duration

@OptIn(MazewallExperimental::class)
fun runTool(workspace: Path): Int =
    MazewallProcess.builder(Path.of("/bin/cat"), "$workspace/input.txt")
        .allowReadOnly(workspace)
        .networkPolicy(ProcessNetworkPolicy.DenyAll)
        .procAccess(ProcAccess.NONE)
        .start()
        .use { process -> process.runAndWait(Duration.ofSeconds(5)) }
```

To keep a fixed command catalog usable **after** `ProcessLockdown.install(...)`, open a `SealedProcessSpawner` before lockdown and bind typed slots with `ArgSlot.bind(...)` (`EnumChoice`, `BoundedInt`, `Token`, `ScopedPath`).

Try it end-to-end with:

```bash
./gradlew :demos:cli-demo:runSubprocessWedgeExample --console=plain
```

### Explicit v1 limitations of `MazewallProcess`

| Boundary / Constraint | Current behavior |
|---|---|
| **Tier 1 `ProcessLockdown.Preset.MAZEWALL` mutual exclusion** | Fails closed once any Mazewall Seccomp filter is installed on the host JVM (`ContainmentChildLaunch.requireUnfiltered`). |
| **No `prlimit64` / `setrlimit` resource quotas** | Linux `rlimits` share/affect same-UID state (`RLIMIT_NPROC`) or break runtimes (`RLIMIT_AS`); use outer container/VM limits or delegated cgroup v2. |
| **L4 port rules only (no L7 SSRF filtering)** | `AllowTcpConnect(ports)` filters TCP ports on Landlock ABI v4+ (Linux 6.7+) and blocks UDP DNS. It does not inspect hostnames or IPs (localhost/IMDS); pair `DenyAll` or an external egress proxy for L7 control. |
| **Linux / glibc / static `PT_INTERP` bounds** | Linux `x86_64` qualified; `STRICT` requires `glibc >= 2.34` (`posix_spawn_file_actions_addclosefrom_np`) and outer container profiles allowing `close_range`. `#!` shebang scripts are rejected. Granting `LANDLOCK_ACCESS_FS_EXECUTE` to `PT_INTERP` (`ld-linux`) blocks direct `/bin/sh` `execve`, but user-space `ld-linux` (`openat` + `mmap PROT_EXEC`) / `dlopen` can still load readable `0644` ELFs inside allowed paths (and a confined `java` binary can re-exec unless `denyChildProcessFork(true)` is enabled). |
| **Threat scope (OS vs. application layer)** | Enforces OS syscall/VFS blast-radius bounds, not prompt injection, RAG/cache leaks, or authorized API misuse. See [AI agent threat coverage](docs/internals/research/ai-agent-threat-coverage-and-strategy.md). |

## Quickstart: Profile a workload in tests

[Add Profiler as a test dependency](GETTING_STARTED.md#installation). Run it
with native access in a disposable JVM before applying Enforcer lockdown, since
the profiler starts a helper process.

<!-- consumer: readme-profiler-preview -->
```kotlin
import dev.mazewall.profiler.api.MazewallProfiler
import dev.mazewall.profiler.api.ProfileOptions
import dev.mazewall.profiler.api.ProfileStrategy

fun profileInTests(workload: () -> Unit) {
    val options = ProfileOptions(strategy = ProfileStrategy.USER_NOTIF)
    MazewallProfiler.open(options).use { profiler ->
        val result = profiler.profile(workload)
        println("Complete: ${result.coverage.complete}. Warnings: ${result.coverage.warnings}")
        println(result.toRuntimeProfileYaml("workload"))
        println(result.toProfileDocumentJson())
    }
}
```

Review coverage and warnings before using the report to design a policy.
See the [Profiler guide](profiler/README.md#quick-start).

## Quickstart: Verify transaction TCP I/O (`ScopedBillOfBehavior`)

Database `ROLLBACK` only undoes SQL changes on one connection. `ScopedProfiler`
verifies what TCP traffic crossed the Linux OS boundary during a test block using
`TCP_INFO` byte conservation (works under Docker/K8s/GHA `RuntimeDefault` seccomp
without `seccomp(2)` or `ptrace(2)`).

Requires `--enable-native-access=dev.mazewall.platform` on modular JDK 25+ runs. Core
`ScopedProfiler` and `KernelHound` APIs require no `@OptIn`; `@MazewallExperimental`
applies only to optional `SbobKernelHound` and `PortalKernelHound` bridges. Observations
are JVM-wide across `/proc/self/fd`; serialize parallel tests with `@ResourceLock`.

```java
@Test
void placeOrderDoesNotLeakTcpSideEffects() {
    Assumptions.assumeTrue(ScopedProfiler.isSupported()); // SKIPPED if unsupported

    var txSbob = ScopedProfiler.capture("tx", () ->
        checkoutService.placeOrder(cart)
    );

    txSbob.assertOnlyTcpTo(postgres.getHost(), postgres.getFirstMappedPort())
          .assertMaxActiveSockets(postgres.getFirstMappedPort(), 1);
}
```

For Spring Boot / `DataSourceTransactionManager` suites, attach a compact
`TransactionExecutionListener` (full working HikariCP + TCP H2 example in
[ScopedTransactionGuardIntegrationTest.kt](demos/vulnerable-web-app/src/test/kotlin/demo/vulnapp/ScopedTransactionGuardIntegrationTest.kt)):

- `beforeBegin`: if `tx.isNewTransaction && ScopedProfiler.isSupported()`, push `ScopedProfiler.begin("tx")` onto a `ThreadLocal<Deque<ScopeHandle>>`
- `afterBegin`: if `tx.isNewTransaction` and startup failed, pop and `abort()`
- `afterCommit` / `afterRollback`: if `tx.isNewTransaction`, pop, call `end().assertOnlyTcpTo("127.0.0.1", dbPort).assertMaxActiveSockets(dbPort, 1)`

Note: default options perform zero JFR `/tmp` dumps on clean no-TCP scopes; when TCP transfers occur (or with opt-in `JFR_DISAMBIGUATED` / `detectEphemeralViaJfr(true)`), `jdk.jfr` dumps and deletes a temporary `.jfr` file in `java.io.tmpdir`. See [docs/architecture/scoped-sbob-profiling.md](docs/architecture/scoped-sbob-profiling.md) for caveats and coverage.

For Layer 2 kernel-level test assertions beyond Layer 1 TCP (DNS/disk hygiene, orphaned async I/O, native FFM/JNI carrier stalls, deterministic `SyscallBarrier` race stretching, and `futex` contention budgets), use `dev.mazewall:kernelhound` (Maven Central publishing is pending the first tagged release; build local snapshots via [GETTING_STARTED.md](GETTING_STARTED.md#installation), and see `mazewall.dev` for project docs):

```java
IoBoundarySpec spec = IoBoundarySpec.builder()
    .scopeName("checkout-tx")
    .dbPorts(dbPort)
    .forbidExternalNetwork(true)
    .forbidDnsLookups(true)
    .forbidDiskIo(true, true)
    .maxActiveDbSockets(1)
    .forbidFdLeaks(true)
    .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX)
    .build();

KernelHound.assertIoBoundary(spec, () -> checkoutService.placeOrder(cart));
```

See the [KernelHound README](kernelhound/README.md) and [Testing with Mazewall guide](docs/guides/testing-with-mazewall.md) for Gradle/Maven setup, `--enable-native-access`, `forkEvery = 1` / `resetToIdle()`, and optional experimental bridges (`SbobKernelHound`, `PortalKernelHound`).

### Tested with Mazewall

Mazewall dogfoods `ScopedProfiler` inside its own verification suites:

- [ScopedBillOfBehaviorTcpOnlyKernelTest.kt](kernelhound/src/freshJvmTest/kotlin/dev/mazewall/kernelhound/ScopedBillOfBehaviorTcpOnlyKernelTest.kt) — verifies warm keep-alive transfers, raw FFM `write(2)` (`NativeOrUnmatched`), 2nd-socket detection, vanished sockets (`FAIL_CLOSED` vs `JFR_DISAMBIGUATED`), opt-in ephemeral JFR detection, and zero JFR temp dumps on clean scopes.
- [ScopedFdHygieneFreshJvmTest.kt](kernelhound/src/freshJvmTest/kotlin/dev/mazewall/kernelhound/ScopedFdHygieneFreshJvmTest.kt) — asserts zero leaked `/proc/self/fd` `(st_dev, st_ino)` descriptors across aborted scopes, JFR dumps, and `MazewallProcess` completions, timeouts, and spawn failures.
- [ScopedTransactionGuardIntegrationTest.kt](demos/vulnerable-web-app/src/test/kotlin/demo/vulnapp/ScopedTransactionGuardIntegrationTest.kt) — real HikariCP + TCP H2 + Spring `TransactionExecutionListener` catching warm mid-TX HTTP leaks, dirty rollback leaks, and `REQUIRES_NEW` 2nd-socket checkouts.

## Experimental containment and integrations

The sections below cover experimental per-worker restrictions and integrations.

### Who Should Care

If your JVM service handles **untrusted input** — XML, YAML, PDF, SQL, user-uploaded files, third-party SDKs — then every one of those code paths runs with the same OS permissions as your authentication layer, your secret store, and your outbound HTTP client.

A successful exploit in your YAML importer is a successful exploit of your entire process.

mazewall lets you wrap trusted code that processes risky input in **kernel-enforced behavioral contracts**. On a contained worker, configured syscalls and filesystem accesses are denied by the Linux kernel. This limits direct data-plane attacks; it does not isolate arbitrary hostile Java code or remove capabilities already present elsewhere in the JVM.

## Try an experimental worker sandbox example

From the repository root, use JDK 25 on Linux with the required Seccomp/Landlock
support (no Clang or native C toolchain is required for `:platform`, `:enforcer`,
`:profiler`, or `:demos:cli-demo`), then run:

```bash
./gradlew :demos:cli-demo:runWorkspaceExample --console=plain
```

Only the opt-in `-PincludeJvmtiEbpfProfiler=true` module invokes `clang -target bpf`
to compile its BTF schema; it is not part of the default build or runtime.

It reads an approved file, proves a real denied sibling open while the host can
still read that sibling, and requires actual worker cleanup. It creates only
private synthetic files and launches a fresh JVM for the permanent process baseline.
Setup/containment failures fail the command rather than falling back unprotected.

- [Core walkthrough](demos/cli-demo/README.md#start-here-an-owned-workspace-read): copy the explicit owner/domain/call pattern.
- [Spring report HTTP API](demos/spring-report-api/README.md): normal report code, real URL/method Security, request-specific JDBC commit/rollback and readiness; no agent framework required.
- [Spring report application](demos/spring-boot-sandbox/README.md#start-here-ordinary-report-generation): normal Java service code, real JDBC and separately approved finished-JAR binding, without an agent or web server.

The new applications are standalone published-artifact consumers with their own
wrappers, locks/checksums and ordinary distributions. Artifact access and exact
version selection remain explicit; a local stage is not a verified remote release.
Their guides distinguish ordinary business code from trusted bootstrap/review and
test-only fault controls.

The [full feature tour](demos/README.md) retains the deeper profiling, lifecycle,
supervision and negative controls. The public synchronous core entry accepts
`Callable<T>` from Java and other JVM languages; see the existing
[Java](tests/consumers/java-api/src/main/java/consumer/JavaApiConsumer.java) and
[Kotlin](tests/consumers/kotlin-api/src/main/kotlin/consumer/KotlinApiConsumer.kt)
consumer examples for API syntax, not additional native proof.

---

## The Problem

### Before mazewall: flat permissions everywhere

Every thread in your JVM today has identical OS-level permissions:

```
HTTP Thread Pool      → can exec, can connect, can write anywhere
YAML Parser Pool      → can exec, can connect, can write anywhere  ← same
PDF Generator Pool    → can exec, can connect, can write anywhere  ← same
XML Importer Pool     → can exec, can connect, can write anywhere  ← same
```

A compromise in any one of these is a compromise of all of them. Log4Shell is the canonical example: the attacker's payload ran inside the logger thread, which had `execve` permission because the rest of the JVM needed it.

### Why Docker doesn't solve this

Docker's seccomp profile is a **city wall** — it applies one policy to the entire container process. That policy is determined by what the *most permissive legitimate thread* needs. Your HTTP handler needs network access, so every thread gets network access. Your startup routine needs process creation, so every thread gets process creation.

Docker can't tailor permissions to your internal business logic. It can't know that your PDF generator should never call home, or that your YAML importer should never spawn a child process. That gap is your attack surface.

```
Docker container (one policy for all):
┌──────────────────────────────────────────────────────┐
│  HTTP Handler    │ needs: execve ✓  network ✓  fs ✓  │
│  YAML Importer   │ needs: execve ✗  network ✗  fs ~  │  ← gets full access anyway
│  PDF Generator   │ needs: execve ✗  network ✗  fs ~  │  ← gets full access anyway
│  XML Importer    │ needs: execve ✗  network ✗  fs ~  │  ← gets full access anyway
└──────────────────────────────────────────────────────┘
  If the YAML importer is compromised → full process access
```

---

## The Solution

### After mazewall: kernel-enforced per-thread contracts

mazewall owns dedicated platform workers and installs the required **kernel-enforced syscall and filesystem restrictions** before admitting synchronous work:

```
HTTP Thread Pool      → default permissions (unchanged)
YAML Parser Pool      → no exec, no network, read /data/in only    [kernel-enforced]
PDF Generator Pool    → no exec, no network, no filesystem writes   [kernel-enforced]
XML Importer Pool     → no exec, no network, read /app/schemas only [kernel-enforced]
```

If trusted parsing code attempts a configured-forbidden syscall, the kernel denies it on that worker. The result is a smaller direct syscall and filesystem-access surface for that workload. The boundary does not prevent a Java-code-execution attacker from hopping to an unrestricted executor, using an inherited file descriptor, or accessing shared JVM memory.

The filter is applied via Linux `prctl`/`seccomp` — the same mechanism Docker uses, applied from inside the JVM, **without root privileges or native C dependencies**. A thread cannot remove an installed Seccomp filter; this monotonicity does not constrain unrestricted sibling threads.

<!-- consumer: readme-owned -->
```kotlin
import dev.mazewall.enforcer.api.ProcessLockdown
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.api.execution.DomainLimits
import dev.mazewall.enforcer.api.execution.InProcessDomain
import dev.mazewall.enforcer.api.execution.ManagedRuntime
import java.time.Duration
import java.util.concurrent.Callable

// Trusted platform-thread bootstrap, before application pools start.
// This application needs no later child processes, including Portal workers.
fun bootstrapOwnedRuntime(): ManagedRuntime = ManagedRuntime.open(
    ProcessLockdown.Preset.MAZEWALL,
    Duration.ofSeconds(10), // preparation deadline
    Duration.ofSeconds(10), // bounded close deadline
)

fun prepareOwnedDomain(runtime: ManagedRuntime): InProcessDomain = runtime.prepare(
    WorkerPolicyBuilder.denyList().build(),
    DomainLimits(workers = 4, maxAdmissions = 64),
)

fun ownedExample(
    domain: InProcessDomain,
    workload: Callable<Int>,
): Int = domain.call(workload)
```

The application lifecycle owner stores the bootstrapped runtime before preparation,
retains the domain, and passes both into subsequent calls with a materialized
synchronous `Callable`. Evaluation never closes them. Admission
counts queued and running work; overload rejects without caller-runs fallback. The
example capacities are configuration, not measured defaults. A caller timeout does
not end execution: retain the invocation handle through `executionEnd()`, request
cooperative cancellation, and use bounded `drain(timeout)`. `close()` reports incomplete
retirement rather than removing filters. Process restrictions are permanent.
Bounded shutdown belongs to that application owner: report `DrainReport.Incomplete`
or `IncompleteDrainException` and retain the same runtime for a later drain retry.
Interrupted evaluation or exceptional delivery does not establish physical end.
Hosts that launch or replace Portal workers need an explicit launch-compatible process
baseline; the no-process-creation example forbids those launches. See
[owned lifecycle guidance](enforcer/README.md#owned-synchronous-workers).

---

## You Don't Write the Policy Yourself

The biggest concern people raise: *"How do I know which syscalls my code actually needs?"*

The `:profiler` module observes your workload during a test run and **generates a policy candidate from the behavior it sees**:

<!-- consumer: readme-profile -->
```kotlin
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.profiler.api.MazewallProfiler

fun discoverCandidate(workload: () -> Unit) {
    MazewallProfiler.open().use { session ->
        val result = session.profile { workload() }
        val base = WorkerPolicyBuilder.denyList()
            .blockProcessCreation()
            .blockNetwork()
            .blockFilesystemMutations()
            .build()
        println(result.toRuntimeProfileYaml("workload")) // SBOB v0.4.0 RuntimeProfile YAML
        println(result.toProfileDocumentJson()) // behavior AND measured coverage
        println(result.toDsl(basePolicyName = "profileBase", base = base))
        // Incomplete coverage throws; it is not authorization to enforce.
    }
}
```

Treat generated output as a policy candidate: validate it against representative normal and failure workloads before enforcing it. Profiling cannot observe every future execution path, dependency upgrade, or deployment environment.

This observe → generate → enforce workflow is the foundation of [SBoB (Software Bill of Behavior)](docs/presentation/article1-threat-model.md) — a behavioral contract that travels alongside your application, analogous to an SBOM for composition but capturing *what your code is allowed to do at runtime*, not just what it contains.

---

## How the Layers Fit Together

mazewall operates in two tiers. Think of it as the difference between the building's outer wall and the locks on the rooms inside:

```
┌─────────────────────────────────────────────────────────────────────┐
│  Host / Container                                                   │
│  ┌──── Docker / Podman (city wall) ──────────────────────────────┐ │
│  │  One Seccomp profile for the entire container process          │ │
│  │                                                                │ │
│  │  ┌─────────── JVM Process ────────────────────────────────┐   │ │
│  │  │                                                         │   │ │
│  │  │  [Tier 1] ProcessLockdown.install(Preset.MAZEWALL)       │   │ │
│  │  │  Nothing in this JVM ever spawns a shell               │   │ │
│  │  │                                                         │   │ │
│  │  │  ┌─ HTTP Thread Pool ──┐  ┌─ YAML Import Pool ───────┐ │   │ │
│  │  │  │  [no extra limits]  │  │  [Tier 2]                │ │   │ │
│  │  │  │                     │  │  ✗ execve   ✗ network    │ │   │ │
│  │  │  └─────────────────────┘  │  📁 /data/in only        │ │   │ │
│  │  │                           └──────────────────────────┘ │   │ │
│  │  │  ┌─ PDF Generator Pool ────────────────────────────┐   │   │ │
│  │  │  │  [Tier 2]                                        │   │   │ │
│  │  │  │  ✗ execve   ✗ network   ✗ filesystem writes      │   │   │ │
│  │  │  └─────────────────────────────────────────────────┘   │   │ │
│  │  └─────────────────────────────────────────────────────────┘   │ │
│  └────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
```

| Tier | API | Scope | Purpose |
|---|---|---|---|
| **Tier 1** | `ProcessLockdown.install(ProcessLockdown.Preset.MAZEWALL)` | Entire JVM | Global backstop — no `execve`/`execveat`/`memfd_create`/`io_uring_*`; HotSpot JIT may still create executable mappings |
| **Tier 2** | `ManagedRuntime.prepare` + `InProcessDomain.call` | Owned platform workers | Required installation before synchronous body entry; finite admission and owned retirement |

> [!IMPORTANT]
> **Stack Tier 1 first.** Tier 2 alone does not fully isolate malicious code that can use standard Java concurrency APIs (`CompletableFuture`, virtual threads) to escape to unrestricted sibling threads. See [docs/architecture/security-model.md](docs/architecture/security-model.md) for the complete threat model.
> Choose the baseline explicitly at trusted bootstrap. A Portal host must retain the
> child-launch permissions it needs; do not install the diagram's no-process-creation
> baseline and expect later worker startup or replacement to succeed.

---

## How It Works (in plain terms)

mazewall combines two Linux kernel features with different histories and deployment models:

| Kernel feature | What it does | Docker equivalent |
|---|---|---|
| **Seccomp-BPF** | Blocks specific syscalls per thread | Container runtimes commonly apply process-wide Seccomp profiles |
| **Landlock LSM** | Restricts filesystem paths per thread | Similar goal to read-only filesystems and bind mounts, but a separate Linux LSM introduced in 2021 |

The difference: Docker applies these at the *container* (process) level. mazewall applies them at the *thread* (executor) level, from inside the JVM, without root privileges and without a native C dependency.

Implementation uses the JDK **Foreign Function & Memory API** (JDK 25) to make the `prctl`/`seccomp` syscalls directly from Kotlin.

Elasticsearch pioneered a process-wide variant of this pattern in the JVM since 2015 (originally configured via `bootstrap.system_call_filter`, now a mandatory, non-configurable startup check). mazewall brings that approach to per-thread granularity, composable with standard Java executor infrastructure.

---

## What Happens When a Policy Blocks an Operation

When Seccomp-BPF or Landlock denies a syscall, the Linux kernel returns an `errno` (`EPERM`, `EACCES`, or `ENOSYS` for a defunct supervisor) rather than killing the JVM. Use [`ContainmentViolationDetector`](enforcer/src/main/kotlin/dev/mazewall/enforcer/api/ContainmentViolationDetector.kt) in `dev.mazewall.enforcer.api` to distinguish kernel-observed denials from JDK permission exceptions:

| Scenario | Kernel / Runtime Outcome | How `ContainmentViolationDetector` Classifies It |
|---|---|---|
| Supervised `USER_NOTIF` denial | Throws structured `ContainmentViolationException` | `KERNEL_OBSERVED` (`isKernelObservedViolation(t) == true`) |
| Landlock or DAC file open denial | `java.nio.file.AccessDeniedException` (`EACCES`) | `JDK_PERMISSION_DENIAL` (inferred; could also be DAC/container LSM) |
| Blocked `execve` / `socket` / `connect` (`ACT_ERRNO`) | `IOException` / `SocketException` with `EPERM` (`errno=1`) or `EACCES` (`errno=13`) | `JDK_PERMISSION_DENIAL` (heuristic match on message / errno) |
| Defunct `USER_NOTIF` supervisor | `ENOSYS` (`errno=38`, "Function not implemented") | `JDK_PERMISSION_DENIAL` when supervisor is defunct |
| Unrelated `EINVAL` (`errno=22`) or missing file | Ordinary JDK exception | `null` (intentionally excluded to avoid false positives) |

Never swallow, downgrade, or silently bypass `EPERM` or `EACCES` in production error handlers.

---

## Built-In Presets & Policy Builders

| API | Blocks | Plain English | Typical use |
|---|---|---|---|
| `ProcessLockdown.Preset.MAZEWALL` | `execve`, `execveat`, `memfd_create`, `io_uring_*`, cross-process inspection (JIT `mmap(PROT_EXEC)` allowed) | No shell / memfd / io_uring; HotSpot can still compile | Process-wide startup on a JIT JVM — install this first |
| `ProcessLockdown.Preset.ELASTICSEARCH` | Upstream Elasticsearch-compatible syscall denylist | Compatibility baseline mirroring ES's bootstrap filter | Migrations from Elasticsearch's syscall filter |
| `ProcessLockdown.Preset.OPENSEARCH` | Upstream OpenSearch-compatible syscall denylist | Compatibility baseline mirroring OpenSearch's bootstrap filter | Migrations from OpenSearch's syscall filter |
| `ProcessPolicyBuilder.denyList()` | Configurable via `.blockProcessCreation()`, `.blockNetwork()`, `.blockFilesystemMutations()`, `.denyExecutableMappings()` | Custom process-wide baseline (no Landlock filesystem mutators) | Specialized Tier 1 baselines passed to `ManagedRuntime.open(...)` or `ProcessLockdown.builder(...).withPolicy(...)` |
| `WorkerPolicyBuilder.denyList()` | Configurable via `.blockProcessCreation()`, `.blockNetwork()`, `.blockFilesystemMutations()`, `.denyExecutableMappings()`, `.filesystem(...)` | Custom thread-scoped policy with optional Landlock rules | Owned `InProcessDomain` workers (XML/YAML/CSV parsers, compute) |

Policies are composable via a builder — see [GETTING_STARTED.md](GETTING_STARTED.md#building-a-custom-policy).

---

## Where to Go Next

For a logical, executable feature tour, open the [JUnit showcase tests](demos/README.md)
and follow the [presenter guide](docs/presentation/PRESENTER_GUIDE.md). Each example
has real assertions, a short outcome trace and its own native/resource lifetime.

### Build verification

Use `./gradlew unitCheck` for host-safe tests and coverage, `./gradlew kernelCheck` for privileged kernel integration tests, and `./gradlew build` for the full merge gate. Normal verification is read-only; run `./gradlew format` or `./gradlew installGitHooks` only when those explicit maintenance actions are intended. Dependency changes require a reviewed `./gradlew dependencies --write-locks --write-verification-metadata sha256` update.

The installed version-controlled `pre-commit` hook runs staged security audits and
`./gradlew unitCheck` (or lightweight documentation validators only on docs-only
commits); `pre-push` runs `kernelCheck`, `verifyGradleReproducibility`, and the
fingerprint-cached rootful Docker `CONFINED` lane (skipping pure-doc pushes, including
new branches against `origin/master`). Any failed verification blocks the commit or
push. See [commit verification](CONTRIBUTING.md#commit-verification) for log locations
and regression checks.

| I want to… | Go to |
|---|---|
| Install and write my first policy | [GETTING_STARTED.md](GETTING_STARTED.md) |
| Auto-generate a policy from my workload | [profiler/README.md](profiler/README.md) |
| Test services for I/O leaks, carrier stalls, races, and lock contention | [docs/guides/testing-with-mazewall.md](docs/guides/testing-with-mazewall.md) |
| Seal and enforce a Spring Boot 4.2+ AOT app with SBoB | [docs/guides/sbob-spring-boot.md](docs/guides/sbob-spring-boot.md) |
| Audit JARs, OCI images, or Maven libraries offline with a capability nutrition label, comparison matrix, and CI diff guard | [docs/guides/sbob-xray.md](docs/guides/sbob-xray.md) |
| Run the 5-row profile-first Zip-Slip, SSRF, and SQLi-limit demo matrix | [Demo README](demos/vulnerable-web-app/README.md) |
| Understand the threat model and what it can't stop | [docs/architecture/security-model.md](docs/architecture/security-model.md) |
| Reproduce the documented demonstrations | [docs/REPRODUCING_RESULTS.md](docs/REPRODUCING_RESULTS.md) |
| Read the deep-dive article series | [Article series](#article-series) |
| Contribute or modify the codebase | [CONTRIBUTING.md](CONTRIBUTING.md) |

---

## Project Modules

| Module | Purpose | Status |
|---|---|---|
| `:platform` | Linux UAPI FFM layouts, native downcalls, owned `FileDescriptor` lifecycle, and socket/daemon transport | Internal ABI boundary (`dev.mazewall.platform`) |
| `:enforcer` | Process lockdown, worker containment, Landlock, `MazewallProcess`, and `USER_NOTIF` supervision | Process lockdown & SBOB projection in preview; worker/`MazewallProcess` experimental |
| `:profiler` | Developer tool — profiles workloads via `USER_NOTIF` and exports SBOB v0.4.0 YAML / policy DSL | Synchronous profiling in preview; generated policies require validation |
| `:kernelhound` | OS-boundary test assertions — `ScopedProfiler`, `KernelHound`, closed Policy ADTs (`DiskPolicy`, `NetworkPolicy`, `DescendantPolicy`, `ThreadLeakPolicy`), `SyscallTarget`/`StackFrameFilter`/`SyscallMatcher`, `DescriptorIdentity`, `FaultErrno` (with narrow `dev.mazewall.kernelhound.spi` for companion bridges) | Graduated core |
| `:kernelhound-sbob` | Experimental bridge compiling static SBoB/X-Ray ceilings and reconciling live syscall observations (`SbobKernelHound`, `SbobEscapeAssertionError`) | Experimental |
| `:kernelhound-portals` | Experimental bridge adapting `PortalLoopbackHarness` & `Capability.ReadFd` grants (`PortalKernelHound`) | Experimental |
| `:portals:runtime`, `:portals:worker`, `:portals:codegen`, `:portals:testing` | Out-of-process worker isolation over framed `AF_UNIX` RPC, `SCM_RIGHTS` read FDs, Gradle/KotlinPoet stubs, and in-memory `PortalLoopbackHarness` | Experimental OS-process isolation (**Linux 5.13+** direct Portals / `RawPortal`; optional **Linux 7.0+ / ABI v8** root daemon) |
| `:sbob:annotations`, `:sbob:schema`, `:sbob:core`, `:sbob:adapters`, `:sbob:graalvm-feature`, `:sbob:cli`, `:sbob:gradle-plugin`, `:sbob:maven-plugin`, `:sbob:runtime`, `:sbob:agent`, `:sbob:spring-boot`, `:sbob:micronaut` | Offline static AOT / GraalVM SBoB analysis & sealing, cross-platform `sbob xray` / `sbob xray-compare` / `sbob xray-diff` / `sbob xray-aggregate` (`:sbob:cli`), Gradle `xraySbob` / `xrayDiffSbob` / `xrayCompareSbob` / `xrayAggregate` (`:sbob:gradle-plugin`), JDK 17+ Maven `sbob:xray` / `sbob:xray-diff` / `sbob:xray-compare` / `sbob:xray-aggregate` (`:sbob:maven-plugin`), `-javaagent` Stage K0 guard, and Stage K1 ratchet + explicit enclaves | Preview (`sbob xray` / `sbob xray-compare` / `sbob xray-diff` / `sbob xray-aggregate` / Gradle & Maven X-Ray plugins cross-platform offline; `W2` path-scoped Stage K1 locked to Linux 7.0+ ABI v8+ `TSYNC`) |
| `:demos:sbob-demo` | 5-act end-to-end SBoB showcase | 🚫 Demo only |
| `:demos:cli-demo` | Interactive CLI exploits showcase | 🚫 Demo only |
| `:demos:agent-sandbox-demo` | Custom supervised tool compartments and offline JUnit controls | Experimental demo |
| `demos/spring-boot-sandbox` | Finished-JAR singleton, JDBC and owned execution | Standalone published consumer |
| `demos/spring-report-api` | Reviewed HTTP report API with Spring Security, H2 JDBC, and owned workers | Standalone published consumer |
| `:demos:vulnerable-web-app` | Profile-first Spring Boot 5-row matrix (Zip-Slip, SSRF, and documented SQLi limit) | 🚫 Demo only |

---

The library is actively developed. Core sandboxing (`ProcessLockdown.Preset.*`, `ProcessPolicyBuilder`, `WorkerPolicyBuilder`) and the profiler workflow have automated test coverage, but APIs and behavior can change. Before evaluating it in an application, reproduce the relevant demonstrations, use dedicated platform-thread pools, install the process-wide baseline first, and review the [threat model](docs/architecture/security-model.md) and [backlog](docs/internals/backlog/).

---

## Article Series

Background reading on the kernel mechanics and threat model:

| Part | Title | Focus |
|---|---|---|
| **1** | [Do You Really Know What Your App Is Doing at Runtime?](docs/presentation/article1-threat-model.md) | Seccomp, Landlock, SBoB concepts |
| **2** | [Let Your Code Build Its Own Sandbox](docs/presentation/article2-profiler.md) | Dynamic profiling, USER_NOTIF daemon |
| **3** | [Thread-Scoped JVM Containment: The Mechanics](docs/presentation/article3-enforcement.md) | FFM bridge, GC safepoints, Loom VT |
| **4** | [The Attacks We Actually Stop](docs/presentation/article4-attacks.md) | Log4Shell, fileless malware, io_uring bypass |
| **5** | [Generating an SBoB for Java: What's Missing](docs/presentation/article5-graalvm.md) | Dynamic classloading, GraalVM AOT |
| **6** | [Beyond the Thread: Isolates, WebAssembly, Tooling](docs/presentation/article6-isolates.md) | GraalVM Isolates, WASI, sidecar portals |

---

## License

Apache License 2.0.
