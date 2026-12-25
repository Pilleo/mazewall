---
title: "SbobJvmProfileCodec.fromYaml fails open to WriteProfile.W2 on missing/typoed keys, ignores unknown YAML keys, corrupts dot-prefixed strings, and ships dead serializers"
severity: "HIGH"
status: "open"
dependencies: []
component: "sbob"
target_files:
  - "sbob/schema/src/main/kotlin/io/mazewall/sbob/schema/SbobJvmProfile.kt,sbob/schema/src/main/kotlin/io/mazewall/sbob/schema/internal/YamlSupport.kt"
target_symbols:
  - "SbobJvmProfile,SbobJvmProfileCodec,YamlSupport"
open_questions: false
---

# [HIGH] SbobJvmProfileCodec.fromYaml fails open to WriteProfile.W2 on missing/typoed keys, ignores unknown YAML keys, corrupts dot-prefixed strings, and ships dead serializers

**Context:** SbobJvmProfileCodec accepts any non-blank schemaVersion, ignores unknown keys in all 10 map decoders, defaults missing absentAndDenied to emptySet() (failing open to WriteProfile.W2), allows required/denied effect overlap, fails to quote leading '.' scalars in YamlSupport, and emits 11 unused kotlinx.serialization serializer classes.

**Needed:** Enforce exact SCHEMA_VERSION, strict key allowlists, mandatory absentAndDenied, disjoint required vs denied effects, leading-dot quoting and strict String scalar typing in YamlSupport, and remove dead @Serializable annotations if unused by frozen sbob/core.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-SBOB (`:sbob:schema`)
- **Execution Phase:** Phase A (Immediate Parallel — `sbob/schema/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `SbobJvmProfile.kt:194, 344-482`: `SbobJvmProfileCodec.fromYaml` accepts any non-blank `schemaVersion`, never rejects unknown keys in any of its 10 map decoders, and reads `absentAndDenied` via `optionalStringList` (defaulting typos/omissions to `emptySet()`, which makes `ProcessEffects.writeProfile` at L112-120 fail open to `WriteProfile.W2`).
- `SbobJvmProfile.kt:105-110, 148-156`: does not reject overlapping `required` vs `absentAndDenied` (or `handlerEffects` vs `deniedEffects`).
- `YamlSupport.kt:187-200, 258-277`: `needsDoubleQuotes` omits leading `'.'`, so `".50"` serializes unquoted and reparses as `Double(0.5)`; `optionalString` calls `this[key]?.toString()` silently coercing maps/lists/booleans.
- `SbobJvmProfile.kt:11, 18, ...`: carries 11 `@Serializable` annotations emitting unused `$$serializer` ABI clutter (verify frozen `sbob/core` does not call `.serializer()` before removing `@Serializable`).

### Implementation Blueprint
1. Validate `schemaVersion == SCHEMA_VERSION`, enforce strict key allowlists (`requireAllowedKeys`) in all 10 YAML decoders, and require `absentAndDenied` via `requireStringList`.
2. Enforce `required intersect absentAndDenied == emptySet()` and `handlerEffects intersect deniedEffects == emptySet()` in `init`.
3. Quote leading `'.'` in `YamlSupport.needsDoubleQuotes` and reject non-`String` YAML values in `optionalString`/`optionalStringList`.
4. Check `rg 'SbobJvmProfile\.serializer|Json.*SbobJvmProfile' sbob/core` — remove `@Serializable` from `SbobJvmProfile` models only if frozen `sbob/core` never references their generated serializers.

### Module Boundary & Parallel-Agent Guardrails
- Touch only `sbob/schema/` (and `sbob/schema/api/schema.api` if `@Serializable` is safe to drop). Zero edits to frozen `sbob/core/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :sbob:schema:check :sbob:core:test` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021604-945-sbobjvmprofilecodec-fromyaml-fails-open-to-writeprofile  file: issue-20261225-021604-945-sbobjvmprofilecodec-fromyaml-fails-open-to-writeprofile.md -->
