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

**Context:** ABI v4 (`memfd_create` sparse-sealed shared memory + 65,536-entry / 16 MiB interned dictionary) has shipped for `JvmtiStackSlotReader`, eliminating `process_vm_readv` for stack-slot and dictionary reads. However, `aarch64` CI qualification and path-reading `process_vm_readv` (syscall argument strings / sockaddr buffers) under `yama.ptrace_scope=3` remain open.

**Needed:** Add or wire an `aarch64` CI job covering `profiler/native` CTest and `:profiler:stackSlotIntegrationTest`, and evaluate removing/mitigating remaining path-reading `process_vm_readv` calls under `yama=3`.

---
<!-- id: issue-20261230-225131-915-architecture-b-qualify-aarch64-ctest-stackslotintegratio  file: issue-20261230-225131-915-architecture-b-qualify-aarch64-ctest-stackslotintegratio.md -->
