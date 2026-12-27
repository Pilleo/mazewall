---
title: "Extract PortalWorkerBootstrapShell and unify PortalFilePin onto PathPin.Pinned"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "portals"
open_questions: false
---

# [MEDIUM] Extract PortalWorkerBootstrapShell and unify PortalFilePin onto PathPin.Pinned

**Context:** `PortalWorkerMain` and `PortalNativeWorkerMain` duplicate worker bootstrap boilerplate, and `PortalSealedSpawnerMain` maintains its own `PortalFilePin` (introducing a TOCTOU gap instead of forwarding a pinned descriptor to `PreExecLandlockLauncher`) plus a rogue raw `LANDLOCK_CREATE_RULESET_NR` probe.

**Needed:** Extract shared `PortalWorkerBootstrapShell` for `PortalWorkerMain` and `PortalNativeWorkerMain`, unify `PortalSealedSpawnerMain`'s `PortalFilePin` onto `PathPin.Pinned` (fixing TOCTOU and forwarding to `PreExecLandlockLauncher`), and remove the raw `LANDLOCK_CREATE_RULESET_NR` probe.

---
<!-- id: issue-20261227-174603-510-extract-portalworkerbootstrapshell-and-unify-portalfilep  file: issue-20261227-174603-510-extract-portalworkerbootstrapshell-and-unify-portalfilep.md -->
