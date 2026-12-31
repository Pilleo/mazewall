---
title: "sbob:core: XrayArtifactIdentityLoader misattributes shaded JARs via unstripped dependency pom.properties"
severity: "HIGH"
status: "open"
dependencies: []
open_questions: false
---

# [HIGH] sbob:core: XrayArtifactIdentityLoader misattributes shaded JARs via unstripped dependency pom.properties

**Context (Problem):** When a shaded JAR omits its own `META-INF/maven/.../pom.properties` and `Automatic-Module-Name` but leaves behind a single unstripped dependency `pom.properties`, `XrayArtifactIdentityLoader.resolveIdentity` treats `coords.size == 1` as the owning artifact's identity. This silently attributes the entire host JAR's OS effects, JVM effects, and risk flags to the wrong Maven coordinate with **zero** `SHADED_OR_UNIDENTIFIED_ARTIFACT` guarantee gap — corrupting SBOM/X-Ray attribution, allowlist policy generation, and risk triage.

**Evidence:**
- `sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/XrayArtifactIdentityLoader.kt:144-162` collects every `META-INF/maven/.../pom.properties` entry into `coords` without checking whether the artifact actually ships classes matching that coordinate's package/relocation prefix or whether unrelated top-level packages dominate the archive.
- `sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/XrayArtifactIdentityLoader.kt:191` immediately returns `Triple(coords.firstKey(), coords.values.first(), emptyList())` whenever `coords.size == 1`, bypassing `resolveShadedIdentity(...)` (`lines 198-218`).
- In Tier 3 `:sbob:core` X-Ray testing (`docs/internals/research/oss-bug-hunt-findings-tier3.md`), `kafka-clients-4.4.0.jar` (`11 MB`) relocated `commons-net` into `org/apache/kafka/shaded/org/apache/commons/net/*` while leaking unstripped `META-INF/maven/commons-net/commons-net/pom.properties` (`3.13.0`) and omitting its own `pom.properties` / `Automatic-Module-Name`. `DependencyXrayScanner.scanJar(...)` attributed the entire JAR — including `PROCESS_EXEC`, `JVM_ATTACH_JMX`, `NET_*`, `FS_*`, `ENV_AND_NET_EXFIL_PAIR`, and `DYNAMIC_CLASS_DEFINE` — to `commons-net:commons-net:3.13.0` with **no** `SHADED_OR_UNIDENTIFIED_ARTIFACT` gap.

**Proposed Fix:**
- Cross-check a single `pom.properties` / `pom.xml` coordinate in `sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/XrayArtifactIdentityLoader.kt` before trusting it as the whole-archive identity:
  - Detect relocated shaded trees (e.g., `*/shaded/*`, `*/internal/*`, or mismatches where the coordinate's package root / `artifactId` is absent or only a tiny fraction of top-level `.class` packages while unrelated packages dominate).
  - Check whether the JAR filename stem strongly disagrees with the single `pom.properties` `artifactId` (keeping legitimate rename/classifier artifacts considered carefully).
  - When a single coordinate looks embedded/leaked rather than authoritative, route through `resolveShadedIdentity(...)` (or emit `SHADED_OR_UNIDENTIFIED_ARTIFACT` warning with the embedded coordinate listed as a witness rather than overwriting the JAR identity).
- Preserve existing behavior for normal single-coordinate library JARs and keep `XrayGuaranteeGapCode` / `sbob/core/api/core.api` unchanged unless a new gap code is strictly warranted.

**Acceptance Criteria:**
- Regression unit test constructing a synthetic shaded JAR containing `org/example/host/*` classes plus an unstripped relocated dependency `META-INF/maven/commons-net/commons-net/pom.properties` (`3.13.0`) verifies it is NOT attributed as `commons-net:commons-net` and emits `SHADED_OR_UNIDENTIFIED_ARTIFACT` (recording `commons-net:commons-net` as an embedded/witness coordinate).
- Existing legitimate single-coordinate JAR tests continue to resolve to their Maven `groupId:artifactId` with no false gap.

---
<!-- id: issue-20261231-103542-819-sbob-core-xrayartifactidentityloader-misattributes-shade  file: issue-20261231-103542-819-sbob-core-xrayartifactidentityloader-misattributes-shade.md -->
