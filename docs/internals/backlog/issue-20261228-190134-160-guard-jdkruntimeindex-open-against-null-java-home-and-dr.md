---
title: "Guard JdkRuntimeIndex.open against null java.home and drop unused :sbob:graalvm-feature CLI dependency"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "sbob"
target_files:
  - "sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/JdkRuntimeIndex.kt"
  - "sbob/cli/build.gradle.kts"
  - "sbob/core/src/test/kotlin/io/mazewall/sbob/core/EdgeCasesAndCoverageTest.kt"
target_symbols:
  - "JdkRuntimeIndex"
open_questions: false
---

# [MEDIUM] Guard JdkRuntimeIndex.open against null java.home and drop unused :sbob:graalvm-feature CLI dependency

**Context:** JdkRuntimeIndex.open(targetJdkHome: Path?) (JdkRuntimeIndex.kt:122-124) unconditionally evaluates Path.of(System.getProperty("java.home")).toRealPath() before checking targetJdkHome. When running under GraalVM Native Image or an embedder where java.home is null, open() throws NullPointerException immediately even when --target-jdk-home is explicitly supplied, instead of resolving runningHome lazily/null-safely and failing closed with SbobFailureException(ExitCode.ERR_INVALID_JDK_IMAGE). Additionally, sbob/cli/build.gradle.kts declares api(project(":sbob:graalvm-feature")) despite :sbob:cli having zero references to io.mazewall.sbob.graalvm, pulling an automatic module with optional com.oracle.svm.* references onto the CLI runtime classpath.

**Needed:** Make runningHome resolution in JdkRuntimeIndex.open null-safe so explicit targetJdkHome works when java.home is null and missing java.home without targetJdkHome fails closed with ERR_INVALID_JDK_IMAGE; remove api(project(":sbob:graalvm-feature")) from sbob/cli/build.gradle.kts; add unit tests and verify with ./gradlew :sbob:core:test :sbob:cli:check.

---
<!-- id: issue-20261228-190134-160-guard-jdkruntimeindex-open-against-null-java-home-and-dr  file: issue-20261228-190134-160-guard-jdkruntimeindex-open-against-null-java-home-and-dr.md -->
