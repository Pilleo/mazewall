# Tier E B2.2/B2.3 & T4 Nonreach + External Retransformation Audit (2026-12-14)

- **Audited Runtime Image:** `mazewall-t4-prep:jdk25.0.5_8-local` (`Eclipse Temurin 25.0.5+8-LTS`, `jdk25u:7ec19fb1eda7e42498b7ee4ebde29f77aa961a1c`, Linux `x86_64`)
- **Related Issues:** [issue-20261103-085251-359](../backlog/resolved/issue-20261103-085251-359-provide-live-pre-call-stack-context-before-user-no.md), [issue-20261104-122636-957](../backlog/resolved/issue-20261104-122636-957-establish-safe-java-reentry-handling-for-live-nati.md)
- **Production Guard Boundary:** Both production Live refusal guards (`ContainedExecutors.kt:160`, `OwnedDomain.kt:1503`) remain closed. Production `libmazewall_stack_agent.so` exported symbols and `DT_NEEDED` libraries remain unchanged (`open_boundary_export_test` and `live_stack_context_export_test` passed).

---

## 1. Audited Artifact Inventory (Temurin `25.0.5+8-LTS`)

| Role | Path (`$JAVA_HOME/lib/...`) | SHA-256 | GNU Build ID | Direct `DT_NEEDED` |
|---|---|---|---|---|
| `libnio` | `lib/libnio.so` | `1db89f7ef9251543c9bf46c6355046d8ba8b6620ed908c7f9487e52db3ecee08` | `ece722b9a471d54a2130d3b0527b619f292ce884` | `libjava.so`, `libnet.so`, `libdl.so.2`, `libpthread.so.0`, `libc.so.6` |
| `libjava` | `lib/libjava.so` | `af54a944d819ebfdec651a9b6b77dc7a4126c871f6b74dcf1fd69aa8edd17053` | `0bd8fdb397f13e08981b5562d6702d75df281eca` | `libjvm.so`, `libdl.so.2`, `libc.so.6` |
| `libjvm` | `lib/server/libjvm.so` | `30b96b2f2b69f313f4c85d9b437511a1d97e64c29a3d13b0abd6b07c7f50335b` | `49ff061ffbe2553a0ed0e14cdb2b170d5bb83b6e` | `libdl.so.2`, `libpthread.so.0`, `librt.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2` |
| `libinstrument` (`RETRANSFORM_TEST_V1` only) | `lib/libinstrument.so` | `ff58ba0bde5c5354ac8c491e7f20332d56e29496f33d0aa5fc6e298ae0e6abcf` | `07ca0cb28ba3b6f0db9aff63a0c5c163783a1456` | `libjava.so`, `libjli.so`, `libjvm.so`, `libdl.so.2`, `libc.so.6` |
| `libjimage` | `lib/libjimage.so` | `88ced83e4ab71de48bc47768dd45f5519bd73d7d0364bff4aa871de3552b6016` | `04c6a23725762f7e8528f0d866eabb28e4c04d99` | `libjvm.so`, `libdl.so.2`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2` |
| `libmanagement` | `lib/libmanagement.so` | `39fb702886f68e16f2c017a1e23fca8a77f05ba951b016e8d3266447e153a75b` | `29116bedf2d76362c1e92467b7e2a6e2ccc7e8c` | `libjava.so`, `libjvm.so`, `libc.so.6` |
| `libmanagement_ext` | `lib/libmanagement_ext.so` | `2d9dd9d7cd89b71db467f3fcbbe5c0a8ca8859d3a1b1c92cb84fcdd6d45b8a64` | `d72985cb10f2b0232525cd96d8561859f0fd5132` | `libjava.so`, `libjvm.so`, `libc.so.6` |
| `libsimdsort` | `lib/libsimdsort.so` | `14d6082adcb8410b5a4662f481c23bb5f7136b684b2249844d499d4384c7b29a` | `b567340fbf4982bd565a4fe04ba0128e5553cd03` | `libdl.so.2`, `libm.so.6`, `libc.so.6` |
| `libzip` | `lib/libzip.so` | `2d2dca90819a74081e9374879f462961cd87ec30093bbc38e6e4285d7ed5cd35` | `208e85bd64d46af6806a5db648bcc383dafeeb67` | `libjava.so`, `libjvm.so`, `libc.so.6` |

---

## 2. Call-Chain Disassembly & 5-Library Binary Nonreach Proof

1. **`libnio.so` `Java_sun_nio_fs_UnixNativeDispatcher_open0` (`0xe950`):**
   - Retries `open64@plt` (`0x8630`) while `errno == EINTR` (`4`).
   - On failure (`eax == -1`, `errno != EINTR`), calls `JNU_NewObjectByName@plt` (`0x86f0`, resolved to `libjava.so` `0x1a0a0`) to construct `sun/nio/fs/UnixException`, then throws via JNI `Throw` (`*0x68(%rax)`).
2. **`libnio.so` `Java_sun_nio_fs_UnixNativeDispatcher_openat0` (`0xe9e0`):**
   - Loads stored GOT pointer at `0x16100` (`my_openat_func`, `libc.so.6` `openat64` at `0x127a90`), retries on `EINTR` (`4`), and on error calls `JNU_NewObjectByName@plt` (`0x86f0`).
3. **`libjava.so` `JNU_NewObjectByName` (`0x1a0a0`):**
   - Invokes JNI `EnsureLocalCapacity`, resolves the exception class and `<init>`, and constructs the object via JNI `NewObjectV`, firing JVMTI `MethodEntry` on `UnixException.<init>` before any constructor bytecode executes.
4. **Machine-verified 5-library symbol nonreach (`LC_ALL=C comm -12`):**
   - Checked sorted undefined symbols (`nm -D -u`) of `libnio.so`, `libjava.so`, and `server/libjvm.so` against all defined exported symbols (`nm -D --defined-only`, symbol types `[TWVRBiuD]`) across `libjimage.so`, `libmanagement.so`, `libmanagement_ext.so`, `libsimdsort.so`, and `libzip.so`:
     - `libnio.so` ∩ `{5 libs}` = **empty (0 symbols)**
     - `libjava.so` ∩ `{5 libs}` = **empty (0 symbols)**
     - `server/libjvm.so` ∩ `{5 libs}` = **empty (0 symbols)**
   - None of the five mapped libraries participate in `open0`, `openat0`, `JNU_NewObjectByName`, `JNI_CreateJavaVM`/`GetEnv`, or any `DT_NEEDED` dependency of `libnio.so` or `libjava.so`. They are strictly runtime-mapped image artifacts checked in the 30-role `T4V2` manifest (`live_distribution_manifest.cpp`).
5. **`libinstrument.so` (`RETRANSFORM_TEST_V1` only):**
   - `DT_NEEDED` links `libjava.so`, `libjli.so`, `libjvm.so`, `libdl.so.2`, `libc.so.6`.
   - `LiveRetransformAgent` has a synchronous transformer-free `premain` and drives `Instrumentation.retransformClasses(ModifiableTarget.class)` from a bounded non-owned platform thread without adding any `ClassFileTransformer` or cooperative latch.

---

## 3. Executed Qualification Suites (2026-12-14)

- **Temurin `25.0.5+8-LTS` Unfiltered Native CTest (`mazewall-t4-prep:jdk25.0.5_8-local`, `--cap-drop=ALL --cap-add=CHECKPOINT_RESTORE`):**
  - **161/161 passed (0 failed, 0 skipped)** in `49.16 s`, including:
    - `live_stack_agent_retransform_only` and `live_stack_agent_retransform_shared`: verified `RETRANSFORM_TEST_V1`, `Available` before retransform, `LiveRetransformAgent` controller invalidation (`Stale`/`GenerationInvalid` `4/9`, surviving shared diagnostics), preparation race refusal on `checkSeal`, and fresh generation recovery after controller join + physical retirement.
    - `live_stack_agent_retransform_refusal`: verified `-javaagent:` refusal under `CLOSED_V1` and co-agent / extra `-javaagent:` refusal under `RETRANSFORM_TEST_V1`.
    - `live_stack_agent_guard_error_path_only` and `live_stack_agent_guard_error_path_shared`: verified prewarmed and cold `open0`/`openat0` error paths (`ENOENT`, `ENOTDIR`, `EACCES` on `chmod 000`) poison the guard and render `mazewall_live_copy_v1` non-`Available` inside `MethodEntry` on `UnixException.<init>` before the first constructor bytecode executes while preserving exact exception class and errno.
    - `live_stack_agent_guard_hiding_only`: verified `GetThreadGroupChildren` + per-thread `MethodEntry` hiding leaves the operation unpublished without reusing a prior task witness, then recovers cleanly with a fresh witness once re-enabled.
- **Host CI-Filtered Native CTest (Ubuntu OpenJDK `25.0.5`):**
  - **126/126 passed (0 failed)** in `28.21 s`.
- **Platform FFM Consumer & Adapter (Commit L `1e9a47bd5`):**
  - Added owner-derived `mazewall_live_match_arguments_v1` consumer in `NativeStackContexts.kt` / `RealNativeStackContexts.kt` with full C ABI oracle verification (`:platform:verifyCAbi`, `:platform:unitCheck`, `:platform:detektMain`, `pre-commit` full build + rootful Docker `CONFINED` kernel lane).
