---
title: "Architecture B: support dynamic/paged dictionary growth beyond 4096 entries and 1 MiB strings"
severity: "MEDIUM"
status: "open"
dependencies: []
target_files:
  - "profiler/native/include/stack_slot_abi.h"
target_symbols:
  - "mw_stack_dict_v1"
open_questions: false
---

# [MEDIUM] Architecture B: support dynamic/paged dictionary growth beyond 4096 entries and 1 MiB strings

**Context:** mw_stack_dict_v1 in ABI v3 is fixed at kMaxDictEntries = 4096 and kMaxDictStringBytes = 1048576 (1 MiB). Large workloads with many distinct methods or long JNI descriptors can saturate the dictionary and trigger dict_entry_overflow_count / dict_string_overflow_count fail-closed warnings in corridor-plan.

**Needed:** Design paged or dynamically grown append-only dictionary segments compatible with lock-free cross-process process_vm_readv reads and incremental StackSlotDictCache synchronization.

---
<!-- id: issue-20261230-225131-929-architecture-b-support-dynamic-paged-dictionary-growth-b  file: issue-20261230-225131-929-architecture-b-support-dynamic-paged-dictionary-growth-b.md -->
