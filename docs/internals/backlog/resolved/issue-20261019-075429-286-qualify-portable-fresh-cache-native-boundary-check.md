---
title: "Qualify portable fresh-cache native boundary checking with explicit artifact custody"
severity: "LOW"
status: "resolved"
priority: low
dependencies: ["issue-20261019-073259-804-run-integration-boundary-host-controls-from-the-st"]
component: "benchmarks"
target_modules: []
target_files:
  - "benchmarks/integration-boundaries/README.md"
target_symbols: []
open_questions: false
needs_kernel: true
core_lock: false
effort: "small"
autonomy: "supervised"
has_side_effects: true
---

# 🟡 [Severity: LOW]: Qualify portable fresh-cache native boundary checking with explicit artifact custody

**Context:**
Historical P617 identities and accepted measurements remain immutable, while the current guide's native reproduction depends on an operator-specific old checkout. Qualify a fresh checking-only run against the already identified separate thread-task3 publication with its new strict coordinate lock, source/JAR/bundle custody, fresh cache, raw validator and actual physical-end assertions. Do not claim adapter-overhead rankings, a new producer publication, fresh registry authenticity, or P617 replacement.

**Needed:**
1. Freeze the exact existing publication metadata/JARs, embedded bundle hash, consumer source/class/JAR, strict lock and CLI before a fresh disposable native run; verify copied first-party JAR equality.
2. Run bounded equivalent-work native smoke in a fresh JVM/cache with the existing policies, limits and ownership assertions unchanged; use the shared verification lock and preserve failed attempts.
3. Validate each genuine raw log with the existing independent corruption controls and frozen expected bundle, retain physical-end outcomes and document a parameterized checking-only recipe without relabeling historical evidence.

## Verified local qualification

The existing publication `0.1.0-thread-task3.c1bfd8a12b61.288b844cceb6` was resolved
strictly and installed without lock regeneration. Before native execution,
froze/verified all seven first-party JAR copies, POM/module metadata, consumer
source/JAR/classes, strict lock and actual embedded worker ZIP hash
`a7b8176a6a19b3c12b4c29f770808133a6e31194a6069055b2860a2d608e4d9f`.

Four separate fresh-JVM/cache runs at1/22/1024/65536 bytes exited0. Each actual
raw validator passed all80 independent corruption controls. Each log contains
the actual acquired child/JDK-thread end observations, canonical complete
managed drain and correct post-drain refusals. First-party source/lock/JAR and
publication metadata hashes remain unchanged afterward. The final extracted
README native recipe also ran successfully; reusing its existing output directory
was rejected without changing its successful raw/exit receipts.

Evidence: `.superpowers/sdd/2026-10-19-boundary-fresh-native/`, especially
`publication-freeze.json`, `native-acceptance.json`, per-payload argv/raw/validator
receipts and the documented recipe. Independent review found no shipping
recipe/evidence defects.

These are checking receipts for a distinct existing local publication, NOT P617
replacement, a new registry-install/authenticity proof, actual Koog/Spring-adapter
overhead measurements, equivalent isolation, performance rankings or ACE proof.
Final review found that the recipe still assumed a harness-created temporary
directory. It now requires an explicit existing absolute writable `BOUNDARY_TMP`,
rejecting missing/relative/nonexistent input before creating evidence. The exact
recipe passed using a fresh `/tmp/mwb.*` directory, all80 raw corruption controls
and complete physical-end accounting; output reuse again left receipts unchanged.
That final correction is recorded in
`.superpowers/sdd/2026-10-19-strict-analyzer-repair/portable-recipe-review-fix.json`.
The separate root analyzer correction and full optional build now pass. Keep open
for scoped integration; external registry access remains separately blocked.

## Resolution (2026-12-13)
- Fixed in commit 91c32fe1b (portable fresh-cache native boundary checking with artifact custody).

---
<!-- id: issue-20261019-075429-286-qualify-portable-fresh-cache-native-boundary-check  file: issue-20261019-075429-286-qualify-portable-fresh-cache-native-boundary-check.md -->
