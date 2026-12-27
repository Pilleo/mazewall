---
title: "Harden legacy SupervisorDaemon with DaemonSecurityAttestation.lockAndInstall and align ConfinedHelperConfinement ABI<8 policy"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "enforcer"
open_questions: false
---

# [MEDIUM] Harden legacy SupervisorDaemon with DaemonSecurityAttestation.lockAndInstall and align ConfinedHelperConfinement ABI<8 policy

**Context:** Legacy `SupervisorDaemon` does not invoke `DaemonSecurityAttestation.lockAndInstall`, and `ConfinedHelperConfinement`'s Landlock ABI < 8 handling needs alignment with the repository's fail-closed containment policy.

**Needed:** Harden legacy `SupervisorDaemon` with `DaemonSecurityAttestation.lockAndInstall` and align `ConfinedHelperConfinement` ABI < 8 behavior with the fail-closed policy (with focused regression tests).

---
<!-- id: issue-20261227-174603-124-harden-legacy-supervisordaemon-with-daemonsecurityattest  file: issue-20261227-174603-124-harden-legacy-supervisordaemon-with-daemonsecurityattest.md -->
