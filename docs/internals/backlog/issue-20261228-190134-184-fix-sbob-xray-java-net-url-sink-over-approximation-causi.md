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

**Context:** `jdk-sink-catalog.tsv` (lines 32 and 179–182) maps `java/net/URL#openConnection()`, `URL#openStream()`, `URL#openConnection(Proxy)`, and `URL#getContent(...)` unconditionally to `NET_CONNECT_TCP,FS_READ`. Because `ClassLoader.getResource`/`getResources` (`META-INF/services/...` and `.class` resources) returns `jar:file:` URLs read via `URL.openStream()`, `sbob xray` produces false `JVM_EFFECT_NET_CONNECT_TCP`, `CLINIT_OS_SINK`, and `ENV_AND_NET_EXFIL_PAIR` alarms.

Reproducible provenance (run on `:demos:vulnerable-web-app:bootJar` — `vulnerable-app.jar`):

```bash
./gradlew :demos:vulnerable-web-app:bootJar :sbob:cli:installDist --console=plain
sbob/cli/build/install/cli/bin/cli xray \
  --jar demos/vulnerable-web-app/build/libs/vulnerable-app.jar \
  --format json \
  --output /tmp/vulnapp-xray.json
```

Measured output (`analyzedArtifactCount = 52`, `unanalyzedArtifactCount = 0`, `completeness = COMPLETE_WITH_STATIC_LIMITATIONS`):
- `JVM_EFFECT_NET_CONNECT_TCP`: **13 of 18** flagged artifacts (**72.2%**, or **25.0%** of all 52 analyzed artifacts) have **only** `java/net/URL#*` TCP witnesses: `com.fasterxml.jackson.core:jackson-core`, `com.fasterxml.jackson.core:jackson-databind`, `com.thoughtworks.xstream:xstream`, `module:io.mazewall.enforcer`, `module:kotlin.stdlib`, `module:spring.beans`, `module:spring.boot`, `module:spring.boot.autoconfigure`, `module:spring.boot.jarmode.tools`, `module:spring.core`, `module:thymeleaf`, `org.apache.logging.log4j:log4j-api`, `org.apache.logging.log4j:log4j-core`.
- `ENV_AND_NET_EXFIL_PAIR`: **6 of 10** flagged artifacts (**60.0%**) have **only** `java/net/URL#*` TCP witnesses: `module:io.mazewall.enforcer`, `module:spring.beans`, `module:spring.boot`, `module:spring.core`, `org.apache.logging.log4j:log4j-api`, `org.apache.logging.log4j:log4j-core`.
- `CLINIT_OS_SINK` (`<clinit> reaches JVM_EFFECT_NET_CONNECT_TCP`) driven by `java/net/URL#openStream()`: `module:spring.core` (`SpringProperties#<clinit>()V`) and `org.apache.logging.log4j:log4j-api` (`PropertyFilePropertySource#loadPropertiesFile`, `ProviderUtil#loadProvider`).

**Needed:** Distinguish ambiguous/resource URL#openStream, URL#openConnection, and URL#getContent reads from concrete TCP socket/HTTP client connect sinks in XrayArtifactAnalyzer risk-flag evaluation (while preserving sound static SBoB ceiling guarantees), and add regression tests in DependencyXrayScannerTest verifying ClassLoader resource reads in <clinit> do not fire CLINIT_OS_SINK or ENV_AND_NET_EXFIL_PAIR without a concrete network sink.

---
<!-- id: issue-20261228-190134-184-fix-sbob-xray-java-net-url-sink-over-approximation-causi  file: issue-20261228-190134-184-fix-sbob-xray-java-net-url-sink-over-approximation-causi.md -->
