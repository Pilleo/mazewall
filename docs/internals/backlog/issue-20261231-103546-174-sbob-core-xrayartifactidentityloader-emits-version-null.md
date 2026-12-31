---
title: "sbob:core: XrayArtifactIdentityLoader emits version=null for JPMS-only JARs lacking Maven pom.properties"
severity: "LOW"
status: "open"
dependencies: []
open_questions: false
---

# [LOW] sbob:core: XrayArtifactIdentityLoader emits version=null for JPMS-only JARs lacking Maven pom.properties

**Context (Problem):** When a JAR lacks `META-INF/maven/.../pom.properties` and `pom.xml` (common for Gradle-published or JPMS-first artifacts), `XrayArtifactIdentityLoader.resolveIdentity` falls back to `"module:$moduleName"` and unconditionally sets `version = null` — even when version metadata is present in `META-INF/MANIFEST.MF` (`Implementation-Version` / `Bundle-Version`) or `module-info.class`. This degrades versioned reporting, SBOM diffing, and X-Ray policy tracking across popular ecosystem libraries.

**Evidence:**
- `sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/XrayArtifactIdentityLoader.kt:139-162` returns `coords to moduleName` without extracting manifest (`Implementation-Version`, `Bundle-Version`) or JPMS `module-info.class` version metadata.
- `sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/XrayArtifactIdentityLoader.kt:193` returns `Triple("module:$moduleName", null, emptyList())` whenever `coords.isEmpty() && moduleName != null`.
- Confirmed live with `version=null` in Tier 2 (`docs/internals/research/oss-bug-hunt-findings-tier1-tier2.md`) and Tier 3 (`docs/internals/research/oss-bug-hunt-findings-tier3.md`):
  - `org.conscrypt:conscrypt-openjdk-uber:2.10.0` (`module:org.conscrypt`, `version=null`)
  - `jdbc-v2-0.11.3.jar` (`module:com.clickhouse.jdbc`, `version=null`)
  - `clickhouse-data-0.11.3.jar` (`module:com.clickhouse.data`, `version=null`)
  - `clickhouse-http-client-0.11.3.jar` (`module:com.clickhouse.client.http`, `version=null`)
  - `clickhouse-jdbc-0.11.3-all.jar` (`module:com.clickhouse.jdbc`, `version=null`)
  - `grpc-netty-shaded-1.86.0.jar` (`module:io.grpc.netty.shaded`, `version=null`)
  - `lucene-core-10.6.1.jar` (`module:org.apache.lucene.core`, `version=null`)
  - `okhttp-jvm-5.5.1.jar` (`module:okhttp3`, `version=null`)
  - `zstd-jni-1.5.7-23.jar` (`module:com.github.luben.zstd-jni`, `version=null`)
  - `snappy-java-1.1.10.7.jar` (`module:org.xerial.snappy.snappy-java`, `version=null`)

**Proposed Fix:**
- Extend `extractCoordinates` / `resolveIdentity` in `sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/XrayArtifactIdentityLoader.kt` (and its caller passing `module-info.class` attributes, if needed) to extract a fallback version in priority order when `coords.isEmpty()` and `moduleName != null`:
  1. `module-info.class` `Module` attribute version (if present and non-blank).
  2. `META-INF/MANIFEST.MF` `Implementation-Version` (excluding placeholder values such as `"unspecified"` / `"unknown"`).
  3. `META-INF/MANIFEST.MF` `Bundle-Version` (trimmed).
- Leave `version = null` when no authoritative internal metadata exists rather than guessing unverified versions from arbitrary filenames (or explicitly document if filename fallback is ever opted in).

**Acceptance Criteria:**
- Regression unit tests verify that a JPMS-only JAR without `pom.properties` resolves its `module:<name>` version from `Implementation-Version`, `Bundle-Version`, or `module-info.class` version when present, and remains `null` when absent.
- Existing coordinate-resolution tests pass with no change to Maven `pom.properties` precedence.

---
<!-- id: issue-20261231-103546-174-sbob-core-xrayartifactidentityloader-emits-version-null  file: issue-20261231-103546-174-sbob-core-xrayartifactidentityloader-emits-version-null.md -->
