---
title: "Fix sbob xray java.net.URL sink over-approximation causing false NET_CONNECT_TCP alarms on ClassLoader resources"
severity: "HIGH"
status: "open"
dependencies: []
component: "sbob"
target_files:
  - "sbob/core/src/main/resources/io/mazewall/sbob/core/jdk-sink-catalog.tsv"
  - "sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/XrayArtifactAnalyzer.kt"
  - "sbob/core/src/test/kotlin/io/mazewall/sbob/core/DependencyXrayScannerTest.kt"
target_symbols:
  - "XrayArtifactAnalyzer"
open_questions: false
---

# [HIGH] Fix sbob xray java.net.URL sink over-approximation causing false NET_CONNECT_TCP alarms on ClassLoader resources

**Context:** jdk-sink-catalog.tsv (lines 32 and 179-182) maps java/net/URL#openConnection(), URL#openStream(), URL#openConnection(Proxy), and URL#getContent(...) unconditionally to NET_CONNECT_TCP,FS_READ. Because ClassLoader.getResource/getResources ('META-INF/services/...' and '.class' resources) returns jar:file: URLs read via URL.openStream(), sbob xray flags ~72% of standard runtime JARs—including spring-core, logback-core, kotlinx-coroutines-core, and io.mazewall.enforcer (DeploymentOrigin#selectedBytes)—with false CLINIT_OS_SINK (<clinit> reaches JVM_EFFECT_NET_CONNECT_TCP) and ENV_AND_NET_EXFIL_PAIR risk flags.

**Needed:** Distinguish ambiguous/resource URL#openStream, URL#openConnection, and URL#getContent reads from concrete TCP socket/HTTP client connect sinks in XrayArtifactAnalyzer risk-flag evaluation (while preserving sound static SBoB ceiling guarantees), and add regression tests in DependencyXrayScannerTest verifying ClassLoader resource reads in <clinit> do not fire CLINIT_OS_SINK or ENV_AND_NET_EXFIL_PAIR without a concrete network sink.

---
<!-- id: issue-20261228-190134-184-fix-sbob-xray-java-net-url-sink-over-approximation-causi  file: issue-20261228-190134-184-fix-sbob-xray-java-net-url-sink-over-approximation-causi.md -->
