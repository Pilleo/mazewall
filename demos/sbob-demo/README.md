# SBoB v0.4.0 End-to-End 5-Act Showcase (`:demos:sbob-demo`)

Self-contained end-to-end tour demonstrating Mazewall's SBoB static analyzer, sealed Fat JAR integrity, HotSpot `-javaagent` bytecode enforcement, Spring Boot Stage K1 two-stage kernel ratcheting, Spring AI `@Tool` enclaves, and GraalVM Native Path A vs. Path B parity.

## Commands

Run the interactive CLI tour:

```bash
JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64 ./gradlew :demos:sbob-demo:run --console=plain
```

Run the presentation & unit verification suites:

```bash
JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64 ./gradlew :demos:sbob-demo:presentationTest --console=plain
JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64 ./gradlew :demos:sbob-demo:check --console=plain
```

## Five Acts Covered

1. **Act 1 — Static AOT RTA & Dead-Code Elimination:** Builds and seals a Spring Boot 4.2 AOT Order + AI Markdown Service Fat JAR, pruning unreachable `DeadSupportDiagnosticGadget` (`ProcessBuilder`) out of `sbob-classes.allow`, placing `JVM_EFFECT_PROCESS_EXEC` in `absentAndDenied`, projecting `/api/v1/orders/⋯` endpoints, and marking `NET_BIND_LISTEN`, `FS_WRITE_MUTATE`, and `NATIVE_LIB_LOAD` as `steadyStatePostStartupDrop`.
2. **Act 2 — Fail-Closed Reflection Escape & Tamper Gates:** Demonstrates `Exit Code 14` (`ERR_UNBOUND_REFLECTION_OR_ESCAPE` with BFS witness path) on unannotated `Class.forName(var)` vs. passing with `@SbobReflectiveCaller`, and `Exit Code 21` on mutated `sbob-classes.allow` or unindexed `META-INF/sbob/` entries.
3. **Act 3 — Live HotSpot `-javaagent` Enforcement:** Launches the sealed Fat JAR under `-javaagent`: normal launch exits `0`, dynamic loading of pruned `DeadSupportDiagnosticGadget` triggers `POISON_CLASS` (`SecurityException`), `-Dspring.aot.enabled=false` exits `12`, `-Xlog:gc*:file=...` exits `25`, and `-XX:AOTCache=...` exits `22`.
4. **Act 4 — Two-Stage Kernel Ratchet & Traffic Gates:** Exercises `:sbob:spring-boot` (`SbobStageK1RatchetListener`, `PreRatchetServletFilter`, `PreRatchetWebFilter`, `ManagementChildTrafficGate`, `MessageListenerDeferralBeanPostProcessor`) proving child context isolation, pre-ratchet HTTP holding, MQ deferral, ADR-001 ordering, and gate release.
5. **Act 5 — Spring AI `@Tool` Enclave & GraalVM Benchmark:** Verifies the `@Tool` enclave denies all 12 `JVM_EFFECT_*` values while retaining host `JVM_EFFECT_NET_CONNECT_TCP`, compares Path A RTA vs. Path B Points-To (`Effects(Path B) ⊆ Effects(Path A)`), and engages `SbobNativeBootstrap.engageNativeStageK0`.
