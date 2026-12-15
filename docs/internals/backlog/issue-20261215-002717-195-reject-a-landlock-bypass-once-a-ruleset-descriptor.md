---
title: "Reject a Landlock bypass once a ruleset descriptor exists"
severity: "MEDIUM"
status: "open"
priority: high
dependencies: []
component: "enforcer"
target_modules:
  - ":enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/landlock/LandlockState.kt"
  - "enforcer/src/test/kotlin/io/mazewall/landlock/LandlockApplyResultTest.kt"
target_symbols:
  - "LandlockInstall"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Reject a Landlock bypass once a ruleset descriptor exists

**Context:** `LandlockInstall.evaluate` accepts `LandlockInstallEvent.Bypassed` from every state and returns `Applied` with no effects. From `ConfiguringRuleset` or `Enforcing` that drops the owned ruleset descriptor, because only `Failed` and `RestrictionApplied` emit `CloseFd`. From `Failed` it replaces the failure with `Applied`. `LandlockSession.applyUnsupportedAbi` sends `Bypassed` only before `Begin`, while the session is still `Uninitialized`. `LandlockApplyResultTest` checks `Begin`, `RulesetCreated`, `RestrictionApplied`, and `Failed`, and never evaluates `Bypassed`.

**Needed:** Allow `Bypassed` only from `Uninitialized`. Refuse it from any phase that holds a ruleset descriptor, and refuse it from `Failed`. Keep the decision pure. Cover the accepted and refused cases in `LandlockApplyResultTest`.

Verify with `./gradlew :enforcer:test --tests io.mazewall.landlock.LandlockApplyResultTest`.

---
<!-- id: issue-20261215-002717-195-reject-a-landlock-bypass-once-a-ruleset-descriptor  file: issue-20261215-002717-195-reject-a-landlock-bypass-once-a-ruleset-descriptor.md -->
