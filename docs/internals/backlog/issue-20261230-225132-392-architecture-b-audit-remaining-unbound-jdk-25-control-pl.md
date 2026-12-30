---
title: "Architecture B: audit remaining unbound JDK 25 control-plane native methods against real-workload stack_origin_counts"
severity: "LOW"
status: "open"
dependencies: []
target_files:
  - "profiler/native/include/stack_slot_abi.h"
target_symbols:
  - "BindingKind"
open_questions: false
---

# [LOW] Architecture B: audit remaining unbound JDK 25 control-plane native methods against real-workload stack_origin_counts

**Context:** Architecture B currently binds 17 JDK 25 native boundaries matching SubprocessUserNotifFilter.TRAPPED_SYSCALLS. Real-workload stack_origin_counts may still show UNKNOWN origins for additional unbound JDK 25 control-plane native methods that trigger monitored syscalls.

**Needed:** Collect stack_origin_counts across representative JDK 25 workloads and audit any unbound control-plane native methods for inclusion in BindingKind and stack_slot_agent.cpp.

---
<!-- id: issue-20261230-225132-392-architecture-b-audit-remaining-unbound-jdk-25-control-pl  file: issue-20261230-225132-392-architecture-b-audit-remaining-unbound-jdk-25-control-pl.md -->
