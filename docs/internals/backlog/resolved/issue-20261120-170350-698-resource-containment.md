---
title: "Resource containment"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: []
target_files: []
target_symbols: []
open_questions: false
---

# 🟡 [Severity: HIGH]: Resource containment

**Context:**
Enforce worker CPU, memory, process/thread and other relevant resource limits through cgroups; prevent a compromised worker from exhausting host resources. (Java4Shell-roadmap P1 #8)

**Needed:**
1. Enumerate the resource classes to contain: CPU, memory, process/thread counts, file descriptors, I/O.
2. Implement the containment limits through the available mechanism (cgroups or equivalent) at worker admission.
3. Add positive and negative containment tests: exceeding limits fails fast without damaging the host.
4. Wire containment into Portal readiness/startup gates.
5. Run owning focused checks and the project completion gate.

## Resolution (2026-12-02)

Portal profiles cover CPU, cgroup memory, JVM heap, Linux tasks, process file
descriptors, and operator-selected block-device BPS/IOPS. Required Linux
controls are installed and verified before guest admission. The worker applies
its own soft and hard `RLIMIT_NOFILE`, and the broker and worker bind the observed
values to startup authorization. A [per-runtime aggregate capacity budget](./issue-20261103-101536-305-expose-and-validate-aggregate-portal-capacity-befo.md)
rejects process and configured-memory excess before broker acquisition.

JDK 25 unit and delegated integration tests verify successful admission,
rejection for unavailable or invalid limits, and physical worker/cgroup cleanup.
The native suite reads kernel-applied CPU, memory, task, file-descriptor, and
I/O controls. The full JDK 25 host and confined build passed.

---
<!-- id: issue-20261120-170350-698-resource-containment  file: issue-20261120-170350-698-resource-containment.md -->
