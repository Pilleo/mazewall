---
title: "Live Corridor: non-ASCII java.io paths fail closed (NestedOrCallback) via OpenJDK JNU_GetStringPlatformChars String.getBytes upcall"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] Live Corridor: non-ASCII java.io paths fail closed (NestedOrCallback) via OpenJDK JNU_GetStringPlatformChars String.getBytes upcall

**Context:**
On OpenJDK 25, legacy `java.io` file opens (`FileInputStream.open0`, `FileOutputStream.open0`, `RandomAccessFile.open0`) fail closed with `EPERM` (`Incomplete(reason=NestedOrCallback)`) for non-ASCII / non-BMP paths even though `enforcer/native` encodes `PathDigest` as strict RFC 3629 UTF-8.

Root cause confirmed via real-kernel diagnostic trace and `objdump -d` of OpenJDK 25 `libjava.so`:
- `fileOpen` calls `JNU_GetStringPlatformChars` -> `getStringPlatformChars0`.
- For pure ASCII strings (`String.coder == LATIN1` and all bytes `< 0x80`), OpenJDK 25 stays in C with zero Java upcalls.
- For any non-ASCII / non-BMP string (`String.coder != LATIN1` or byte `>= 0x80`), `getStringPlatformChars0` jumps to `getStringBytes`, performing `env->CallObjectMethod(jstr, String_getBytes_ID)` (`java.lang.String.getBytes()`) inside `open0` **before** calling `open64(2)`.
- That upcall fires JVMTI `MethodEntry` while `GuardState::Admitted` is armed in `enforcer/native/src/live_stack_jni.cpp` (`method_entry`: `case GuardState::Admitted: poison_guard(); return;`), intentionally poisoning the worker's Live snapshot with `Reason::NestedOrCallback`.

NIO (`FileChannel.open` -> `UnixNativeDispatcher.open0`/`openat0`) is **unaffected** because `UnixPath` encodes UTF-8 bytes in Java before entering `open0`. `LiveCorridorWriteParityChild.Mode.NON_BMP_FIS_UPCALL_DENIED` locks in the current fail-closed contract on real kernels.

**Needed:**
Decide whether to support non-ASCII legacy `java.io` paths safely without weakening `GuardState::Admitted` `MethodEntry` poisoning (e.g., documenting NIO as the supported non-ASCII path API or designing a strictly scoped, verified solution in `libmazewall_live_stack.so`), and add regression coverage for non-ASCII `java.io` paths if enabled.

---
<!-- id: issue-20261230-123925-720-live-corridor-non-ascii-java-io-paths-fail-closed-nested  file: issue-20261230-123925-720-live-corridor-non-ascii-java-io-paths-fail-closed-nested.md -->
