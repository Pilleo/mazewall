---
status: proposal
owner_packages: ["dev.mazewall.enforcer.api", "dev.mazewall.profiler.api"]
last_verified: 2026-12-15
---

# SBOB concept

Status: concept. Not implemented.
Spec pin: [sbob-spec 0.4.0](https://github.com/k8sstormcenter/sbob-spec/blob/main/spec/sbob-v0.4.0.md) (`apiVersion: profiles.sbob/v1beta1`, `kind: RuntimeProfile`). The website summary still says 0.3.2. That summary is not the pin.
Date: 2026-12-15.

This document consolidates the interop design, the static Spring Boot generator, and the open problems. The enforcement projection in detail is [proposal-sbob-spec-interop.md](proposal-sbob-spec-interop.md). Where the two disagree, this file is the concept of record and the interop file is the projection procedure.

## What this is

An SBOB here is a `RuntimeProfile` that names the syscalls, execs, opens, and peers a process may use. Two producers are in scope.

The profiler records one run and writes a learned document. The enforcer reads any 0.4.0 document and installs the part seccomp and Landlock can express.

The static generator does not run the application. It takes a JVM identity and a Spring Boot fat JAR. The JVM supplies a method-to-syscall catalog and a bookkeeping floor. The JAR, after Spring AOT, supplies the methods that can run. The bill is the floor union the catalog rows for those methods.

That bill is a ceiling. It is not a trace, and it is not a statement of intended behavior. A person still has to decide intent. The spec says only a document annotated `sbob/managed-by: User` may govern a workload. Neither producer writes that annotation.

## What already exists

The in-repo object called an SBoB is private JSON: `opens`, `fsWritePaths`, `syscalls`, `execs`, `connects`. `enforcer/src/main/resources/sbob.schema.json` describes that object. `SbobParser.parseJsonToPolicy` maps names and paths onto a caller-supplied base and drops unknown syscall names. `BillOfBehavior.toPolicy()` refuses observed exec and connect destinations because they cannot be enforced.

That object is not a `RuntimeProfile`.

`TraceEvent.Exec` stores a path and no argv. An exec entry without `args` admits only an empty argument vector (spec 2.3.2). Opens are path strings, not `{path, flags, processes}`. Connects are `host` plus an optional port, not an `egress` neighbor.

Landlock in this tree has no TCP port rules. `getNetAccessMask` sets a global connect or bind mask when those syscalls are denied.

Two hardcoded floors exist, and neither is a per-JVM bookkeeping catalog. `BpfFilter.getJvmCriticalNrs` always allows `futex`, `sched_yield`, `rt_sigreturn`, `rt_sigaction`, `rt_sigprocmask`, `madvise`, `gettid`, `close`, `mmap`, `mprotect`, `pkey_mprotect`, and `arch_prctl` on x86_64. `JvmFloorPresets.fullJvmFloor()` adds the class-loading reads (`read`, `pread64`, `lseek`, `fstat`, `fstatat`, `statx`, `munmap`, `brk`, `getrandom`, `clock_gettime`) and thread lifecycle (`getpid`, `exit`, `exit_group`, `write`, `prctl`, `fcntl`). Those lists keep a HotSpot process from deadlocking. They do not include ZGC `userfaultfd`, Loom `eventfd2` and `epoll_wait`, or a Graal JIT `memfd_create`. The research is [jvm-syscall-floor-research.md](../internals/research/jvm-syscall-floor-research.md). `JvmFloorWorkload` and `./gradlew :enforcer:runJvmFloor` are the stress harness, not the catalog.

Track 3 in the master roadmap is this generator, frozen: read `AutoConfiguration.imports`, run `processAot`, scan with the JDK `classfile` API, and fail on unbounded `Class.forName`, an FFM downcall, or an unverified `.so`. This concept is that track, plus the JVM catalog the track did not name.

## Decisions

Enforcement of a 0.4.0 document is best-effort. `project` returns a policy and a fidelity report. It does not refuse a document because a field cannot be expressed. The report is part of the return value.

That widens argument lists, DNS names, addresses, and path patterns by default. It is an explicit choice, not a silent fallback. Three cases still throw: the text is neither a `RuntimeProfile` in `profiles.sbob` nor the legacy private JSON; a grouped document is projected without a container name; the `sbob/subject-type` label disagrees with `subject`. Install still fails closed when the policy asks for a Landlock feature the running kernel does not have.

The static generator refuses, rather than emitting `syscalls: ["*"]`, when the method set is not closed or the JVM identity has no floor and no catalog. A wrong static answer that is too small is the dangerous direction. A wrong static answer that is too wide is a ceiling, and the report must say so.

No new Gradle module. `:profiler` already depends on `:enforcer`. SnakeYAML is added to `:enforcer` only, with a safe loader, when the interop work is implemented. The private JSON parser stays.

## Interop

Claimed conformance:

| Class | Claim |
|---|---|
| Document producer (chapter 1) | Yes, for documents either producer writes. Chapter 3 collapse is not claimed. |
| Matcher (chapter 2) | No. Projection classifies tokens. It does not admit observations. |
| Composer, verifier, rule engine (chapters 4–6) | No. |
| Second engine (chapter 7) | The projection is the engine's own data. It does not translate CEL and does not emit rules. |

A learned document must not carry `sbob/managed-by: User` (1.2.3, 1.2.4). The enforcer still projects learned documents. The report says the spec does not let that document govern.

Profiler export, `BillOfBehavior.toRuntimeProfile(name, subject, coverage)`:

- `subject` defaults to `host`. `name` is required. An optional workload identity computes the 1.12 slug. Without it, the caller-supplied name is not claimed as a slug.
- Label `sbob/subject-type` equals `subject`. Annotations: `sbob/spec-version: "0.4.0"`, `sbob/status` from coverage, `sbob/completion` `complete` or `partial`.
- Syscall names are Linux names, byte-for-byte. `OPENAT` is not a name. `openat` is.
- Opens are one literal path per entry, with decoded `O_*` flags. `processes` is set only when the opener executable for that event is known. Do not stamp the JVM binary on a child's open.
- Exec entries need argv. `createExecEvent` must read it the same way paths are read. If that read fails, emit `{path, args: [⋯⋯]}`. The run-token matches zero or more arguments (2.3.5). Do not emit a path-only exec entry. Completion becomes `partial`.
- Connects become `egress`. An IP literal goes to `ipAddresses`. A DNS name goes to `dnsNames`. A known TCP port is `{name: TCP-<port>, protocol: TCP, port}`. Protocol is omitted when the event does not know it. `type: external` is written. `identifier` must not be `host-entity`, `host-entity-resolved`, or `host-entity-claimed`.
- Empty sections are omitted (1.3.1). No capabilities, endpoints, ingress, subtract, `seccompProfile`, or call stacks. Stacks stay on `ProfileDocument`.

Path tokens, for both producers and the projection:

- `⋯` (U+22EF) is the one-token. `...` and `…` are literal.
- In a path, a segment that is exactly `⋯` matches one segment. A segment that is exactly `*` matches as in 2.2.5 and 2.2.6. A run-token in a path is literal. `/tmp/⋯⋯` matches nothing (2.10). Do not turn a dead pattern into a directory grant.
- A trailing `*` (`/etc/*`) is applied as a grant on the literal parent. The report says the directory inode itself is included, which the pattern does not match.
- A one-token segment (`/etc/⋯`) is applied as a grant on the literal parent. The report says nested paths are included, which the one-token does not match.
- `*`, `/*`, and any pattern whose literal prefix is empty or `/` grant `/` only when the base does not already allow that access. The report says the filesystem is unrestricted by that entry.

Projection is onto a caller-supplied base. Absent sections are not deny-all. An absent `syscalls` list must not kill the JVM. The JVM floor is always unioned. A subtract of a floor syscall is ignored and reported. Literal opens, literal exec paths, and numeric TCP ports are applied. A subtract that needs a hole inside a granted directory is reported and not applied. New policy fields `allowedTcpConnectPorts` and `allowedTcpBindPorts` add `LANDLOCK_RULE_NET_PORT` rules when the set is non-empty and the ABI is at least 4. An empty set must not set the net handled-access mask.

Unknown fields round-trip. Legacy `parseJsonToPolicy` stays on the private JSON path.

## Static generator

Inputs:

- `java.home` of the JVM that will run the process, plus the GC and the launch flags that select a VM subsystem
- the Spring Boot fat JAR
- the Spring environment `processAot` must evaluate (profiles and properties)
- the moment the bill describes: process start, or after `ApplicationReadyEvent`
- whether production will run with `spring.aot.enabled=true`

Output: a learned `RuntimeProfile`, plus a report that names the tuple, the methods that contributed dangerous calls, and every section that was not constrained.

```text
syscalls = vmFloor(jvm) ∪ catalog(jvm, method) for method in walk(jar, aotRoots)
```

Application methods do not have their own rows. They contribute the JDK and native-library methods they call.

### Pipeline

1. Identify the JVM: vendor, version, build id, arch, libc, GC, virtual threads, agents, JFR, CDS, `-Xint` or a non-C2 JIT. Refuse a non-Linux JVM. Refuse an identity with no frozen floor and no catalog. Do not borrow a nearby JDK.
2. Load `vmFloor(jvm)` and `catalog(jvm)`.
3. Unpack the fat JAR. Include the launcher classes outside `BOOT-INF/classes`. A walk that starts at the application `main` misses the opens the launcher does before `main`.
4. Run `processAot` by applying `org.springframework.boot.aot` directly. Do not apply the GraalVM native plugin. Pass the production environment. `processAot` is a `JavaExec`. It evaluates conditions against that environment and writes the bean initializer. That initializer is the root set.
5. Walk from `main`, the launcher, the generated initializer, and constant `Class.forName` targets, using `java.lang.classfile`. Follow `invoke` instructions until they hit a catalogued JDK method or a native library. Include AOT-generated sources. A walk of the original JAR alone misses generated query methods and proxies.
6. Refuse if the walk is not closed. See Refusals.
7. Look up each reached catalogued method. Union the floor. Lift constant paths and hosts on those edges into `opens` and `egress`.
8. Emit the document and the report. Record the tuple as non-governing annotations.

The reachability cut is valid only if the deployed process runs with `spring.aot.enabled=true`. Without that flag the JVM ignores the generated initializer and Spring evaluates conditions again. The bill names the flag. A launcher that enforces the bill refuses it when the process is not in that mode.

### Bookkeeping floor

The JVM does not publish this set. `java -XshowSettings` does not include it. The calls sit in HotSpot and libc. Several fire only under pressure. A quiet startup misses GC, C2, and Loom.

The floor is built per identity, two ways, and neither way is trusted alone.

The source pass reads that JDK's `os/linux` and `os/posix` call sites and keeps the ones compiled in for the selected GC. It misses a call that goes through libc, and it misses a branch behind the wrong `#ifdef`.

The stress pass runs that binary under the profiler with the flags the operator will use. It must force the subsystems: allocation until a collection runs, a hot loop until C2 emits code, virtual threads that park, and thread creation. `JvmFloorWorkload` is the start of that harness. A syscall the stress run sees and the source pass did not name is a hole in the source pass. A syscall the source pass names and the stress run never hits stays in the floor. Pressure calls are allowed to be absent from one run.

The emitted floor is the source candidate, frozen, widened only when a stress run shows a missing call. That widening is a committed change. The stress run is not the file the generator emits. Which GC phase appears in one run depends on timing. A floor that is the union of fresh observations flaps between CI runs.

The existing `getJvmCriticalNrs` and `fullJvmFloor()` lists are the small end of this table. They are not a substitute for it.

### Method catalog

Keyed by the same identity as the floor. A row is a `java.*` or `jdk.*` method that can issue a syscall, mapped to the syscalls that method issues on that build, including argument constraints where the call has more than one kernel shape.

`FileInputStream.read` on Temurin 25 with G1 is not the same set as the same method under ZGC, and neither appears in the application class file. A catalog entry for "Java 25" is the wrong table.

The catalog is not a profile of the Spring app. Building a new identity is a recorded run against that `java.home`, plus the source pass. If the identity is missing, the generator stops.

### What AOT, shrinkers, and JPMS each do

`processAot` answers which beans exist for one environment. It leaves every class in the JAR. It does not list syscalls, files, or peers. It does drop auto-configurations whose conditions fail, which is how Tomcat `CGIServlet` leaves the root set. That is the false positive Track 3 named.

Dead-code elimination is the walk, not a second oracle. A class not reachable from the AOT roots is not mapped. jarinker, ProGuard, R8, shade `minimizeJar`, and `jlink` follow static references. They miss `Class.forName`, `ServiceLoader`, and auto-configuration, and they mishandle `BOOT-INF/lib`. They may delete class files after the walk so a later scan cannot see them. They must not decide reachability. If a shrinker and the walk disagree, the build stops. Their keep set, if they are run at all, is the AOT roots plus constant `Class.forName` targets.

JPMS does not know syscalls. `jlink` can drop platform modules the image will not contain (`java.desktop`, `jdk.attach`, `jdk.jfr`) and the native libraries that go with them. That image is part of the JVM identity. A bill built on a full JDK is false for a `jlink` image of the same JDK, and the reverse is false. `java.base` cannot be removed. Threads, GC, JIT `mmap`, and class-loading `openat` stay. A Spring Boot fat JAR is not a module. Nested JARs are not modules. `jlink` cannot take that archive as input. On `java -jar` the application is the unnamed module, and dependency `module-info` files do not decide which beans exist.

`jdeps` is a check. If it and the AOT walk both say `java.desktop` is unused, those catalog rows can be dropped. If `jdeps` says `java.sql` is unused and AOT still instantiates a datasource, `jdeps` is wrong.

Strong encapsulation blocks some `setAccessible` into unopened JDK packages. It does not block `Class.forName` of the application's own classes, and it does not close the unnamed module.

### Refusals

The generator stops, and does not emit `syscalls: ["*"]`, when:

- `Class.forName`, `Method.invoke`, or `ServiceLoader` has a target that is not a constant and not an AOT bean
- `Linker.downcallHandle` has a symbol that is not a constant
- an embedded `.so`, or a `System.loadLibrary` of a library that is not in a catalog, is reachable
- the JVM identity has no frozen floor and no catalog
- the JVM is not Linux
- the shrinker and the walk disagree
- the operator did not say whether production runs with `spring.aot.enabled=true`, or said it does not

### What the document contains

`spec.syscalls` is the join, in Linux names. The report splits that list into floor calls and method-derived calls even though the spec has one list. One flat list cannot be reviewed.

`spec.execs` only when a reached method is `ProcessImpl`, `ProcessBuilder`, or `Runtime.exec` and the command is a constant. Otherwise the method is named in the report and the syscall is `execve` without a command.

`spec.opens` and `spec.egress` only for constants the walk could lift. A computed path contributes `openat` and no path. A computed host contributes `connect` and no peer.

Sections the walk did not constrain are the open problem in Emission. Completion is `partial` whenever any reached method has an unbound path, peer, or native library.

The document is learned. It does not carry `sbob/managed-by: User`.

### Tuple

These are recorded as non-governing annotations. A mismatch means a different document. The enforcer or the launcher refuses the bill when the running tuple differs on a field that changes syscalls.

- JDK vendor, version, build id, arch, libc
- GC and the launch flags that select a VM subsystem (ZGC, virtual threads, agents, JFR, CDS, `-Xint`, a non-C2 JIT)
- kernel family the catalog was built against
- `jlink` module set, or "full JDK"
- fat JAR digest
- Spring environment digest passed to `processAot`
- `spring.aot.enabled` required at runtime
- the moment the bill describes
- catalog and floor version

Three layers expire on different clocks. The floor and the method catalog expire when the JVM identity or the kernel family changes. The reached-method set expires when the JAR or the Spring environment changes. Paths and peers expire when config changes. Baking a JDBC host into the same document as `futex` means a config change invalidates the floor, or a floor change hides a config change. Paths and peers from config are a second artifact, not part of the JAR bill.

## What moves the syscall set

Tied to the process, not to a reached method: GC, JIT, heap flags (`-Xmx`, `AlwaysPreTouch`), virtual threads, agents, JDWP, JFR, CDS, `spring.aot.enabled`, locale, timezone, charset, and `java.security` providers.

Tied to the host, not to the JDK build: architecture, glibc versus musl, kernel (`stat` versus `statx`, `clone` versus `clone3`, `io_uring` present or disabled), and the outer container profile. The JDK probes and falls back. A bill built on a newer kernel can omit the fallback an older host will take. If the runtime already blocks `io_uring_setup`, Netty takes the epoll path. The fat JAR still contains both.

Tied to configuration, not to bytecode: Spring profiles, datasource URL, log path, management port, `JAVA_TOOL_OPTIONS`, and a JAR added on the classpath at launch. The method stays `Socket.connect` or `FileOutputStream.open`. The peer and the path change. Extra classpath is invisible to the walk of the JAR that was scanned.

`clock_gettime` often never enters the kernel when the vDSO handles it. Its absence from a trace is not evidence that the VM does not need a time call on a kernel without the vDSO.

## Stable and risky

Stable means: on a fixed identity, the call is always required or always the same shape. These are floor calls. Their presence is not an application finding. Blocking them kills the process.

- `futex`, `sched_yield`, `rt_sigreturn`, `rt_sigaction`, `rt_sigprocmask`, `gettid`, `close`, `clock_gettime`
- `read`, `pread64`, `write` on a descriptor the VM already holds
- `fstat`, `fcntl`, `exit`, `exit_group`

Risky methods, in the order a review should fail them:

- `Runtime.exec`, `ProcessBuilder`, `ProcessImpl`. The syscall is `execve`. The damage is the child. Record the method, not only the syscall.
- `Class.forName`, `Method.invoke`, `ServiceLoader`, `MethodHandles.Lookup`. The walk is no longer closed.
- `Linker.downcallHandle`, `System.load`, `System.loadLibrary`, and any `.so` under `BOOT-INF/lib`.
- `Socket`, Netty transport selection, `HttpClient`. `connect` is stable as a number. The transport is not: epoll, `io_uring`, or JDK NIO, chosen at startup from what the kernel allows.
- `Files`, `FileChannel`, `FileInputStream`. `openat` is stable. The path is not, unless it is a constant.
- `URLClassLoader` and the Spring Boot launcher. They open JARs that may not be the ones in the scanned archive.

Risky syscalls, if a reached method can issue them, and not part of a name-only floor:

- `execve`, `execveat`, `clone` without `CLONE_THREAD`, `ptrace`, `process_vm_writev`, `pidfd_getfd`
- `bpf`, `perf_event_open`, `userfaultfd`
- `mount`, `unshare`, `setns`, `pivot_root`, `chroot`
- `io_uring_setup`
- `mmap` or `mprotect` with `PROT_EXEC`
- `connect`, `bind`, `listen`

`mmap` without `PROT_EXEC` is both. The floor needs it. An application grant of executable `mmap` is a different fact. A floor that stores only names either kills the VM or grants the dangerous form to application code.

`TSYNC` cannot keep a VM-only call off the application thread. GC and JIT threads are not the request thread, but a process-wide filter has one syscall set. Allowing `mmap` so the JIT can run also allows the request thread to call `mmap`. Seccomp can express `PROT_EXEC`, `CLONE_THREAD`, and some `ioctl` request codes. It cannot express "only the GC thread."

## Assumptions

- The operator can name the JVM build, the GC, and the launch flags. A path to `java` without those flags is not an identity.
- Production will run with `spring.aot.enabled=true`, or the generator will refuse.
- The Spring environment passed to `processAot` is the production environment. The generator does not guess it from the JAR.
- The bill describes one moment: process start, or after ready. The caller chooses. The document records the choice.
- The catalog and the floor are built before this generator runs, and are versioned. This concept does not include shipping a universal Java 25 floor.
- A missing catalog row for a reached native method is a refusal, not an implicit allow and not an implicit deny.
- Shrinkers are optional and are never the reachability source.
- The generated document is a ceiling. Intent, subtract lists, and `sbob/managed-by: User` are a later human edit.
- Best-effort enforcement from the interop design applies when that document is projected. The generator's own refusals are stricter than projection, because a static miss is silent and a projection gap is printed.
- Linux only. Non-Linux JVMs are refused.
- GraalVM native image is out of scope. Graal as a HotSpot JIT is a different identity (`memfd_create`), not a reason to scan Substrate VM.
- OpenJ9 is a different VM. It is refused until it has its own floor and catalog.

## Open problems

Emission. A conforming reader treats an omitted `opens` section as "no open is admitted" (0.4.2, with the stated exceptions). A generator that only fills `syscalls` will be read as "this process opens nothing," which is false. Emitting `*` for sections the walk did not constrain is the honest spec shape, and it must be visible in the report. Calling that document an intended behavior bill will get it enforced as one. This is unresolved.

Install moment. A startup bill installed after ready does nothing about the launch. A steady-state bill installed at process start kills startup. The concept requires the caller to choose. It does not yet say which choice the launcher should make by default.

Argument constraints. The catalog must keep `PROT_EXEC`, `CLONE_THREAD`, and `UFFDIO_*`. The enforcer can express some of those in seccomp today and cannot express "only this thread." A name-only floor is not acceptable for the generator. The interop projection, as written, unions `fullJvmFloor()` by name. That is the deadlock floor, not this catalog. The two must not be conflated when the generator's bill is projected.

Native libraries. Netty's epoll or `io_uring` transport, compression JNI, and JNA are outside the JDK catalog. The walk can see the load. It cannot see the syscalls. Refusal is the chosen default. A later catalog of those libraries is possible. It is not designed here.

Catalog operations. Every JDK CPU update can change `libjvm`. Someone has to rebuild the floor for that exact build before the generator will accept it. A wrong floor is a silent kill or a silent hole. Whether mazewall ships catalogs, or only builds them on the operator's machine from a JDK they point at, is unresolved. Building locally avoids redistributing a vendor JDK's internals. It also means two operators can produce different floors for what they believe is the same identity unless the procedure is fixed.

Source versus stress. Source analysis misses libc and `#ifdef` branches. A profile misses pressure calls. The emitted floor is the frozen source candidate, widened by committed stress findings. There is still no proof the candidate is complete. The document must not be stamped `sbob/completion: complete` on the strength of the floor. Completion refers to the walk, not to a claim that the VM floor is exhaustive.

Kernel fallbacks. `stat` and `statx` are one logical call. A bill that names only the one observed on the build machine breaks on the next host. The catalog needs a group for those pairs, or the kernel family is in the tuple and a mismatch is a refusal. The group widens the bill. The refusal breaks portability. Neither is designed past that statement.

`processAot` executes application code. Condition methods and static initializers run on the build machine. A dependency can act there. The generator is a build-time execution step, not a pure reader of bytes.

Reached is not executed. A method on an admin path still contributes its syscalls. That widens the ceiling. Dropping it makes the bill too small. This generator cannot tell those apart. The report names the methods that contributed dangerous calls so a person can delete the dependency instead of trusting the ceiling.

Config. A new JDBC host is a new `egress` entry and the same `connect`. The tuple does not track that. Those sections stay unbound in the JAR bill, or they are generated from deployed config as a second artifact.

vDSO. A trace that never shows `clock_gettime` is not a floor. The source pass has to keep the call even when one kernel served it from the vDSO.

`io_uring`. A reached Netty transport that allows `io_uring_setup` bypasses a seccomp-only policy unless Landlock is also on. The generator must not treat "method reached" as "safe to allow the syscall" without that pairing. The report says so. The projection does not add Landlock by itself unless the document carries a constraint Landlock can express.

CGLIB and runtime proxies. AOT is supposed to generate them. If a proxy is created only at runtime, the walk never saw it. Those classes usually delegate, so the syscall set does not change. That assumption is unchecked.

Multi-release class files and `invokedynamic`. The walk has to resolve bootstrap methods and `META-INF/versions/<n>`, or it under-reaches on JDK 25.

## Non-goals

- Reference collapse, fragment composition, signatures, CEL, and wire-intent evaluation.
- Applying `spec.seccompProfile`.
- Replacing `BillOfBehavior.toJson()`, `ProfileDocument`, or `SbobParser.parseJsonToPolicy`.
- A GraalVM native-image scan. Track 4 remains a separate backlog item.
- Producing peers and paths of a running server. Those are data. The profiler remains the producer for a trace.
- A universal JVM floor.

## Related

- [proposal-sbob-spec-interop.md](proposal-sbob-spec-interop.md) — projection procedure and profiler export rules
- [proposal-sbob-static-generator.md](proposal-sbob-static-generator.md) — full two-pass RTA static generator, fail-closed exit contract (`10`–`25`), and runtime `-javaagent` / `ApplicationReadyEvent` architecture (v1.5.4)
- [proposal-sbob-graalvm-native.md](proposal-sbob-graalvm-native.md) — GraalVM Native Image Path A (exploded AOT classpath) and Path B (`Feature.afterAnalysis` precision oracle) adaptation
- [jvm-syscall-floor-research.md](../internals/research/jvm-syscall-floor-research.md) — why a profile or a source pass alone is incomplete
- [profiler-usernotif.md](profiler-usernotif.md) — why a bill is a snapshot of a tuple
- Master roadmap Track 3 — the frozen fat-JAR ceiling this concept replaces as the working statement
