---
title: "KernelHound FORBID_NATIVE_LIBRARY_LOAD misses non-.so extracted libraries such as JNA jna*.tmp"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "kernelhound"
target_files:
  - "kernelhound/src/main/kotlin/dev/mazewall/kernelhound/internal/testing/IoBoundaryEffectRules.kt"
  - "kernelhound/src/main/kotlin/dev/mazewall/kernelhound/internal/testing/BlindSpotRules.kt"
  - "kernelhound/src/main/kotlin/dev/mazewall/kernelhound/api/IoBoundarySpec.kt"
target_symbols:
  - "IoBoundaryEffectRules.SHARED_LIBRARY_BASENAME_REGEX"
  - "BlindSpotRules.isReadOnlyRuntimeMapping"
open_questions: false
---

# [MEDIUM] KernelHound FORBID_NATIVE_LIBRARY_LOAD misses non-.so extracted libraries such as JNA jna*.tmp

**Context:** Discovered during Tier 6 OSS bug hunt (JNA 5.19.1, T6-6A). `IoBoundaryEffectRules.SHARED_LIBRARY_BASENAME_REGEX` matches only `*.so` / `*.so.<digits>*` (and `BlindSpotRules.isReadOnlyRuntimeMapping` checks `path.endsWith(".so") || ".so." in path`, while line 62 also exempts `PROT_EXEC`), so JNA's extracted `~/.cache/JNA/temp/jna*.tmp` (loaded via `dlopen` and mapped `r-xp` in `/proc/self/maps`) produced `FORBID_NATIVE_LIBRARY_LOAD=0` and `UNOBSERVABLE_FILE_BACKED_MMAP=1` on `jna8892763953167870275.tmp`. Across the same scope, total `FORBID_DISK_WRITE` was `138`, and `FD_LEAK_DETECTED=1` fired separately on `fd=144 (/tmp/ffizIOvnm (deleted))` (the JNA `qsort` callback closure).

**Needed:**
1. Decide whether to broaden `FORBID_NATIVE_LIBRARY_LOAD` and `BlindSpotRules.isReadOnlyRuntimeMapping` beyond `.so` suffixes (e.g., ELF-magic header check on `openat` targets or explicit `dlopen`-aware rule docs) without introducing false positives.
2. Update `IoBoundarySpec` KDoc and add a regression test covering extracted non-`.so` shared library loads.

---
<!-- id: issue-20270101-001932-524-kernelhound-forbid-native-library-load-misses-non-so-ext  file: issue-20270101-001932-524-kernelhound-forbid-native-library-load-misses-non-so-ext.md -->
