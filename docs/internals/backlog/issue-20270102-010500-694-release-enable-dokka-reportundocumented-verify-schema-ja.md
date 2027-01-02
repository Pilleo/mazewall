---
title: "release: enable Dokka reportUndocumented, verify schema javadoc JAR, and cut over SNAPSHOT docs at v0.1.0-alpha.1"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "release"
target_files:
  - "build-logic/src/main/kotlin/mazewall.publishing-conventions.gradle.kts"
  - "GETTING_STARTED.md"
  - "README.md"
  - "kernelhound/README.md"
target_symbols:
  - "reportUndocumented"
open_questions: false
---

# [MEDIUM] release: enable Dokka reportUndocumented, verify schema javadoc JAR, and cut over SNAPSHOT docs at v0.1.0-alpha.1

**Context:** Pre-release documentation, Dokka API doc completeness, and coordinate cutover tasks required before/at the `v0.1.0-alpha.1` tag release.

**Dependencies:** Execute the `0.1.0-SNAPSHOT` / `publishToMavenLocal` doc cutover at the `v0.1.0-alpha.1` tag cutover (after Maven Central coordinates are published).

**Scope & Exact Anchors:**
1. **Dokka V2 strictness:** Enable `reportUndocumented.set(true)` for public `:kernelhound` API packages in `build-logic/src/main/kotlin/mazewall.publishing-conventions.gradle.kts:48-68` after closing any remaining missing KDoc on public symbols.
2. **Schema javadoc JAR verification:** Verify the `:sbob:schema` javadoc JAR builds and includes expected documentation when publishing with profile `ALL`.
3. **Pre-tag docs cutover (`v0.1.0-alpha.1`):** Switch `0.1.0-SNAPSHOT` / `publishToMavenLocal` snippets to released Maven Central coordinates at:
   - `GETTING_STARTED.md:45,76`
   - `README.md:208`
   - `kernelhound/README.md:9,19-21,37`

**Acceptance Criteria:**
- Dokka V2 `reportUndocumented.set(true)` enabled for public `:kernelhound` API packages and the Dokka/javadoc task completes with zero undocumented-symbol errors.
- Publishing dry-run with profile `ALL` produces a valid, non-empty javadoc JAR for `:sbob:schema`.
- At `v0.1.0-alpha.1` cutover, `GETTING_STARTED.md`, `README.md`, and `kernelhound/README.md` reference the released version and no longer instruct users to rely on `0.1.0-SNAPSHOT` / `publishToMavenLocal`.
- `./gradlew validateDocRefs` and `git diff --check` pass.

---
<!-- id: issue-20270102-010500-694-release-enable-dokka-reportundocumented-verify-schema-ja  file: issue-20270102-010500-694-release-enable-dokka-reportundocumented-verify-schema-ja.md -->
