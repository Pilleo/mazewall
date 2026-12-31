---
title: "sbob:core: XrayArtifactAnalyzer flags ENV_AND_NET_EXFIL_PAIR on env + PROCESS_EXEC with zero network effects"
severity: "LOW"
status: "open"
dependencies: []
open_questions: false
---

# [LOW] sbob:core: XrayArtifactAnalyzer flags ENV_AND_NET_EXFIL_PAIR on env + PROCESS_EXEC with zero network effects

**Context (Problem):** `XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR` implies a network exfiltration pair, yet `exfilSinkEffects` includes `JvmEffect.JVM_EFFECT_PROCESS_EXEC`, causing artifacts that read an environment variable and spawn a local process (with zero network effects) to emit `ENV_AND_NET_EXFIL_PAIR`.

**Evidence:**
- `sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/XrayArtifactAnalyzer.kt:49-55` defines `exfilSinkEffects = setOf(JVM_EFFECT_NET_CONNECT_TCP, JVM_EFFECT_NET_DATAGRAM, JVM_EFFECT_NET_UNIX_SOCKET, JVM_EFFECT_PROCESS_EXEC)`.
- `XrayArtifactAnalyzer.kt:466-477` sets `XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR` whenever `readsAnyEnv && acc.effects.any { it in exfilSinkEffects }`.
- In Tier 2 `:sbob:core` X-Ray testing (`docs/internals/research/oss-bug-hunt-findings-tier1-tier2.md`), `aws-crt-0.50.4.jar` was flagged with `ENV_AND_NET_EXFIL_PAIR` and witness `"Reads environment (AWS_CRT_ARCH) and reaches [JVM_EFFECT_PROCESS_EXEC]"` despite reporting zero network effects (`effects=[JVM_EFFECT_PROCESS_EXEC, JVM_EFFECT_FS_READ, JVM_EFFECT_FS_WRITE_MUTATE, JVM_EFFECT_NATIVE_LIB_LOAD]`).
- Related minor metadata note observed in the same run: `conscrypt-openjdk-uber-2.10.0.jar` reported `artifact=module:org.conscrypt version=null` (no Maven POM coordinates extracted).

**Proposed Fix:**
- Either split process-exec exfiltration into a clearer flag (or rename/document `ENV_AND_NET_EXFIL_PAIR` in `DependencyXrayModels.kt:44` and `docs/guides/sbob-xray.md` to reflect that `PROCESS_EXEC` is intentionally treated as an exfiltration sink, updating `sbob/core/api/core.api` and `xray-report.html:220` if the enum surface changes).
- Note: check `XraySarifSupport.kt:56` and existing regression tests (`DependencyXrayScannerTest`, `DependencyXrayUrlSinkRegressionTest`, `XrayPhase2ReachabilityAndSinksTest`, `XrayPolicySnippetGeneratorTest`) before changing flag semantics.

**Acceptance Criteria:**
- Flag name/witness text and `docs/guides/sbob-xray.md` accurately distinguish env + network sinks from env + `PROCESS_EXEC`, with unit test coverage.

---
<!-- id: issue-20261231-094335-777-sbob-core-xrayartifactanalyzer-flags-env-and-net-exfil-p  file: issue-20261231-094335-777-sbob-core-xrayartifactanalyzer-flags-env-and-net-exfil-p.md -->
