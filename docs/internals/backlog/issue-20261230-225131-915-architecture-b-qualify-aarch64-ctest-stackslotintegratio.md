---
title: "Architecture B: qualify aarch64 CTest/stackSlotIntegrationTest in CI and evaluate memfd_create ABI v4 for ptrace_denied environments"
severity: "MEDIUM"
status: "open"
dependencies: []
target_files:
  - "profiler/native/CMakeLists.txt"
target_symbols:
  - "stack_slot_table"
open_questions: false
---

# [MEDIUM] Architecture B: qualify aarch64 CTest/stackSlotIntegrationTest in CI and evaluate memfd_create ABI v4 for ptrace_denied environments

**Context:** Architecture B currently relies on process_vm_readv (subject to Yama ptrace_scope / ptrace_denied) and has only been qualified on x86_64. Qualify CTest and :profiler:stackSlotIntegrationTest on aarch64 in CI, and evaluate a memfd_create-backed ABI v4 shared-memory transport for environments where ptrace_denied blocks process_vm_readv.

**Needed:** Add or wire an aarch64 CI job covering profiler/native CTest and :profiler:stackSlotIntegrationTest, and write a design evaluation comparing memfd_create ABI v4 against process_vm_readv under ptrace_denied.

---
<!-- id: issue-20261230-225131-915-architecture-b-qualify-aarch64-ctest-stackslotintegratio  file: issue-20261230-225131-915-architecture-b-qualify-aarch64-ctest-stackslotintegratio.md -->
