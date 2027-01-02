---
title: "sbob:schema: fail closed on numeric/key decoding, enforce manifest invariants, drop double conversion, and expand PITest"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "sbob:schema"
target_files:
  - "sbob/schema/src/main/kotlin/dev/mazewall/sbob/schema/internal/YamlSupport.kt"
  - "sbob/schema/src/main/kotlin/dev/mazewall/sbob/schema/internal/RuntimeProfileDecoder.kt"
  - "sbob/schema/src/main/kotlin/dev/mazewall/sbob/schema/SbobLibraryManifest.kt"
  - "sbob/schema/src/main/kotlin/dev/mazewall/sbob/schema/RuntimeProfileCodec.kt"
target_symbols:
  - "YamlSupport"
  - "RuntimeProfileDecoder"
  - "SbobLibraryManifest"
  - "RuntimeProfileCodec"
open_questions: false
---

# [MEDIUM] sbob:schema: fail closed on numeric/key decoding, enforce manifest invariants, drop double conversion, and expand PITest

**Context:** Independent `:sbob:schema` fail-closed decoding, invariant enforcement, and mutation-testing improvements identified during the KernelHound-chain audit. No overlap with active `:kernelhound` PRs.

**Scope & Exact Anchors:**
1. **Fail closed on numeric truncation/overflow:** Reject float truncation and `Long` overflow in `YamlSupport.optionalInt` (`sbob/schema/src/main/kotlin/dev/mazewall/sbob/schema/internal/YamlSupport.kt:340`) and `RuntimeProfileDecoder.decodePort` (`sbob/schema/src/main/kotlin/dev/mazewall/sbob/schema/internal/RuntimeProfileDecoder.kt:262`).
2. **Enforce library manifest invariants:** Add `requireAllowedKeys` and enforce `steadyStateEffects` is a subset of `ceilingEffects` in `sbob/schema/src/main/kotlin/dev/mazewall/sbob/schema/SbobLibraryManifest.kt:43-55,102-129`.
3. **Reject non-String map keys & arbitrary scalar stringification:** Fail closed on non-`String` map keys and arbitrary scalar `toString()` coercion in `sbob/schema/src/main/kotlin/dev/mazewall/sbob/schema/internal/YamlSupport.kt:162-171,293-300`.
4. **Eliminate double tree conversion:** Remove redundant intermediate tree conversion in `sbob/schema/src/main/kotlin/dev/mazewall/sbob/schema/RuntimeProfileCodec.kt:16`.
5. **PITest coverage expansion:** Add `:sbob:schema` PITest targets for:
   - `RuntimeProfileEncoder*`
   - `SbobLibraryManifest*`
   - `SbobJvmProfile*`
   - `SbobSealManifest*`
   - `SbobBundleManifest*`
   - `LibraryCapabilityConfig*`
   - `SbobPatternRenderer*`
   - `RuntimeProfileCodec*`

**Dependencies:** None.

**Acceptance Criteria:**
- Float values, out-of-range `Long` values, non-`String` map keys, and unsupported scalar types fail closed with explicit validation errors (covered by unit tests).
- `SbobLibraryManifest` rejects unknown YAML keys via `requireAllowedKeys` and rejects manifests where `steadyStateEffects` is not a subset of `ceilingEffects`.
- `RuntimeProfileCodec` serializes without redundant double tree conversion while preserving byte-for-byte compact JSON output.
- Expanded `:sbob:schema` PITest targets pass configured mutation thresholds alongside `./gradlew :sbob:schema:test :sbob:schema:apiCheck`.

---
<!-- id: issue-20270102-010500-300-sbob-schema-fail-closed-on-numeric-key-decoding-enforce  file: issue-20270102-010500-300-sbob-schema-fail-closed-on-numeric-key-decoding-enforce.md -->
