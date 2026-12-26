---
title: "CanonicalPolicyJson skips applyIoUringRules plus StrictArtifactJson DoS bounds, pre-SHA-256 ReDoS, NUL escape, dead Obj.init, and NoSuchElementException"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/artifact/CanonicalPolicyJson.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/internal/artifact/StrictArtifactJson.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/OperationPolicyDocument.kt"
target_symbols:
  - "CanonicalPolicyJson,StrictArtifactJson,ReviewedOperationArtifact"
open_questions: false
---

# [HIGH] CanonicalPolicyJson skips applyIoUringRules plus StrictArtifactJson DoS bounds, pre-SHA-256 ReDoS, NUL escape, dead Obj.init, and NoSuchElementException

**Context:** *(Partially fixed: `StrictArtifactJson` now enforces immutable `Obj` defensive copy, document/node/string/digit caps, `\u0000` rejection, and truncated error tokens.)* Remaining: `CanonicalPolicyJson` constructs `PolicyDefinition` directly without `applyIoUringRules` (leaving `io_uring_*` open under Landlock), throws `NoSuchElementException` on missing `kind`, and compiles unbounded `Regex`es before `ReviewedOperationArtifact` verifies `documentSha256`.

**Needed:** Enforce applyIoUringRules (or fail-closed io_uring check) in CanonicalPolicyJson, verify raw UTF-8 SHA-256 before JSON parsing in ReviewedOperationArtifact.load, add document/node/string/digit/regex caps, reject \u0000, validate missing kind with IllegalArgumentException, and fix Obj.init.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Kernel (`:enforcer` artifact JSON)
- **Execution Phase:** Phase A (Immediate Parallel — `enforcer/internal/artifact/` & `OperationPolicyDocument.kt`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `CanonicalPolicyJson.kt:178-193`: constructs `PolicyDefinition(...)` directly without `PolicyDefinition.applyIoUringRules(...)`, leaving `io_uring_*` open on `ACT_ALLOW` + Landlock worker JSON artifacts.
- `OperationPolicyDocument.kt:60-71`: `ReviewedOperationArtifact.load` parses JSON and compiles user `Regex`es (`CanonicalPolicyJson.kt:166-177`) *before* checking `review.documentSha256`, and hashes re-serialized `decoded.sha256()` rather than raw input bytes.
- `StrictArtifactJson.kt:23-28, 247-400`: `ArtifactJson.Obj` `init` copies into a discarded `LinkedHashMap`; parser has no max document length, total AST node cap, string length cap, or integer digit-run cap, reflects unbounded keys/numbers in exception messages, and accepts `\u0000`.
- `CanonicalPolicyJson.kt:219, 282`: calls `value.getValue("kind")` before `fields(...)`, leaking `NoSuchElementException` instead of `IllegalArgumentException`.

### Implementation Blueprint
1. Call `PolicyDefinition.applyIoUringRules(...)` (or fail closed if Landlock is active with `ACT_ALLOW` and `IO_URING` unblocked) in `CanonicalPolicyJson.decodeObject`.
2. Verify `sha256(document.toByteArray(UTF_8)) == review.documentSha256` (and canonical equality) **before** `OperationPolicyDocument.fromJson(document)` in `ReviewedOperationArtifact.load`.
3. Enforce `MAX_DOCUMENT_CHARS = 1_048_576`, `MAX_NODES = 32_768`, `MAX_STRING_CHARS = 16_384`, `MAX_INT_DIGITS = 11`, bounded regex count/length, no duplicate `RegexOption`, truncated reflected tokens, `code in 1 until CONTROL_CHAR_LIMIT` (reject `\u0000`), defensive immutable map in `ArtifactJson.Obj`, and `IllegalArgumentException` on missing `"kind"`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `enforcer/src/main/kotlin/io/mazewall/enforcer/internal/artifact/` and `OperationPolicyDocument.kt`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:test --tests 'io.mazewall.enforcer.internal.artifact.*' :enforcer:test` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021604-932-canonicalpolicyjson-skips-applyiouringrules-plus-stricta  file: issue-20261225-021604-932-canonicalpolicyjson-skips-applyiouringrules-plus-stricta.md -->
