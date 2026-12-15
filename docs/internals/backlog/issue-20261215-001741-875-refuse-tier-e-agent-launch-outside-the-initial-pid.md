---
title: "Refuse Tier E agent launch outside the initial PID namespace"
severity: "HIGH"
status: "open"
priority: high
dependencies: []
component: "profiler"
target_modules:
  - ":profiler"
target_files:
  - "profiler/src/main/kotlin/io/mazewall/profiler/internal/agent/HostPidGate.kt"
  - "profiler/src/test/kotlin/io/mazewall/profiler/internal/agent/HostPidGateTest.kt"
target_symbols:
  - "HostPidGate"
open_questions: false
---

# 🔴 [Severity: HIGH]: Refuse Tier E agent launch outside the initial PID namespace

**Context:** `HostPidGate.requireInitialNamespace` treats `/proc/1/cgroup` text as proof of the initial PID namespace. Any string that contains `init.scope` and omits `/docker/`, `/containerd/`, `/libpod`, and `/kubepods/` is accepted. `HostPidGateTest` locks that in by accepting `0::/../../init.scope`. The source comment also admits a nested pid 1 that is itself systemd. `AgentProfiler.runLive` calls this gate before Tier E attach. `profiler/TIER_E_AGENT.md` says a container without the initial PID namespace is refused before launch. `docs/internals/designs/profiler/tier-e-design.md` section C.1 says `bpf_get_current_pid_tgid()` is an initial-namespace identity, so a nested collector that installs its own pid can miss the target or collide with another host TGID.

The comment's suggested NSpid upgrade does not close the hole. `CheckInitialPIDNamespace` in `profiler/hotspot-agentless/internal/identity/host_pid_namespace.go` requires the `ns/pid` link `pid:[4026531836]`. Its test `nested_self_despite_single_nspid` rejects a nested namespace even when NSpid has one entry.

**Needed:** Decide initial-namespace membership from that same `ns/pid` link, not from a cgroup substring and not from an NSpid count. Keep the decision pure so `HostPidGateTest` can run without a kernel. The test must reject `0::/../../init.scope` and reject cgroup text `0::/init.scope` when the link is not `pid:[4026531836]`. It must accept the initial link. `requireInitialNamespaceFromProc` must use that decision before `AgentProfiler.runLive` attaches. Do not port the Go procfs authentication stack in this change.

Verify with `./gradlew :profiler:test --tests io.mazewall.profiler.internal.agent.HostPidGateTest`.

---
<!-- id: issue-20261215-001741-875-refuse-tier-e-agent-launch-outside-the-initial-pid  file: issue-20261215-001741-875-refuse-tier-e-agent-launch-outside-the-initial-pid.md -->
