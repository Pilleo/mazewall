# Live Corridor Workflow Guide (Lock → Seed → Plan → Seal)

This guide walks through the end-to-end 4-step operator CLI workflow for **Live Corridor** using a single pinned-JAR manifest (`pinned-artifacts.json`, schema `mazewall-artifacts/v1`). It pairs unprivileged **Architecture B** observation (`libmazewall_stack_slot.so` + `USER_NOTIF`) with offline `ADR-008` verification, review-receipt approval, and fail-closed Live Corridor enforcement (`libmazewall_live_stack.so`).

The zero-eBPF corridor CLI (`artifacts-lock`, `corridor-seed`, `corridor-plan`, `corridor-seal`, `corridor-check-upgrade`, `corridor-diff`, `corridor-xray`, `version`) is published directly in `:profiler` as `dev.mazewall.profiler.api.LiveCorridorCli` — no `-PincludeJvmtiEbpfProfiler=true` build flag is required:

```bash
java -cp /path/to/profiler-and-runtime-jars dev.mazewall.profiler.api.LiveCorridorCli <subcommand> [options]
```

If you also use `agent-run` from the optional `:profiler-jvmti-ebpf` distribution (`jvmti-ebpf-tools`), it delegates the same `artifacts-lock`, `corridor-seed`, `corridor-plan`, and `corridor-seal` subcommands to `:profiler`.

For architecture and threat-model details, see:
- [jvmti-ebpf-and-live-corridor.md](../architecture/jvmti-ebpf-and-live-corridor.md)
- [proposal-jvmti-usernotif-hybrid.md](../architecture/proposal-jvmti-usernotif-hybrid.md)
- [ADR-008 (Observational Seeding of Live Corridor Plans)](../decisions/ADR-008-observational-seeding-of-live-corridor-plans.md)

## 1. Lock (`artifacts-lock`)

Pin the entry point, data root, live directory, and SHA-256 digests of every module-path and classpath JAR into a single canonical `pinned-artifacts.json` (`mazewall-artifacts/v1`). `artifacts-lock` resolves symlinks with `toRealPath()`, rejects duplicate roles or non-regular files, and verifies the `--entry` method exists in the pinned `class_path` via offline `LiveCorridorClassIndex` bytecode inspection:

```bash
java -cp /path/to/profiler-and-runtime-jars dev.mazewall.profiler.api.LiveCorridorCli artifacts-lock \
  --entry "com.example.App#handle(Ljava/lang/String;)V" \
  --read-root /srv/app/data \
  --write-root /srv/app/out \
  --live-dir /etc/mazewall/live \
  --module-jar helper=/opt/lib/mazewall-platform.jar \
  --module-jar enforcer=/opt/lib/mazewall-enforcer.jar \
  --module-jar kotlin_stdlib=/opt/lib/kotlin-stdlib.jar \
  --class-jar app=/opt/app/app.jar \
  --native-agent stack_slot=/opt/lib/libmazewall_stack_slot.so \
  --out /abs/path/to/pinned-artifacts.json
```

`artifacts-lock` refuses to overwrite an existing `--out` file. Optional repeatable `--native-agent <role>=<abs-path>` entries are recorded under `"native_agents"` with SHA-256 digests so `corridor-seed` and `corridor-seal` automatically verify `.so` integrity before running the target or probe JVM.

## 2. Seed (`corridor-seed`)

Build and stage the Architecture B native slot agent (`libmazewall_stack_slot.so` + `SHA256SUMS`) from `:profiler`:

```bash
./gradlew :profiler:distStackSlotNative
```

The staged artifacts live under `profiler/build/distributions/stack-slot-native/`.

Run the target JVM in unprivileged Architecture B hybrid mode using the published `:profiler` CLI (`LiveCorridorCli corridor-seed`), which pairs `libmazewall_stack_slot.so` seqlock TLS slots with `:profiler`'s `SUBPROCESS_USER_NOTIF` supervisor and requires zero eBPF or `:profiler-jvmti-ebpf` build flag. All paths passed to `corridor-seed` must be absolute:

```bash
java -cp /path/to/profiler-and-runtime-jars dev.mazewall.profiler.api.LiveCorridorCli corridor-seed \
  --agent /abs/path/to/profiler/build/distributions/stack-slot-native/libmazewall_stack_slot.so \
  --artifacts /abs/path/to/pinned-artifacts.json \
  --out /abs/path/to/profile.json \
  -- /abs/path/to/java -cp /opt/app/app.jar com.example.App
```

`corridor-seed` verifies `--artifacts` JAR digests and any pinned `"native_agents"` `.so` digests on disk, checks that `--out` does not already exist before spawning the child process, accepts repeatable `--classpath <abs-entry>`, `--working-dir <abs-dir>`, and `--timeout-seconds <1..3600>` (default `60`), and writes `profile.json` atomically.

If you need optional eBPF (`--mode ebpf`) or `jvmti-only` (`--mode jvmti-only`) collection, use `jvmti-ebpf-tools agent-run` from `:profiler-jvmti-ebpf`.

Alternatively, embed Architecture B directly from Kotlin/Java without `:profiler-jvmti-ebpf` using `:profiler`:

```kotlin
MazewallProfiler.profileProcess(
    command = listOf("/abs/path/to/java", "-cp", "/opt/app/app.jar", "com.example.App"),
    options = SubprocessProfileOptions.builder()
        .jvmtiStackSlotAgent(Path.of("/abs/path/to/libmazewall_stack_slot.so"))
        .build(),
)
```

> [!NOTE]
> **Full file-open parity under Live Corridor enforcement (NIO + legacy `java.io`, read + scoped write).**
> Live Corridor (`libmazewall_live_stack.so`) enforces all 5 file-open bindings: NIO (`sun.nio.fs.UnixNativeDispatcher.open0`/`openat0` in `libnio`, supporting full RFC 3629 UTF-8 including non-BMP paths) and legacy `java.io` (`FileInputStream.open0`, `FileOutputStream.open0`, `RandomAccessFile.open0` in `libjava`, verified via 32-byte `PathDigest` SHA-256 matching of strict RFC 3629 UTF-8 `jstring` bytes against `TraceeMemoryReader`). Note that on OpenJDK 25, non-ASCII `java.io` paths currently fail closed with `EPERM` (`NestedOrCallback`) because `libjava.so`'s `JNU_GetStringPlatformChars` upcalls into `java.lang.String.getBytes` while `GuardState::Admitted` is armed. Optional scoped writes are mediated through a non-overlapping `--write-root` (`write_root` in `pinned-artifacts.json` + `LiveCorridorAccess.WRITE` + `HelperPurpose.ApplicationWrite` using `openat2(..., RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS)` and regular-file `fstat` verification), including `O_APPEND`, `O_SYNC` (`rws`), and `O_DSYNC` (`rwd`) write flags. Both `libmazewall_stack_slot.so` and `libmazewall_jvmti_ebpf_profiler.so` also support `dladdr`-verified primordial `--module-path` `NativeMethodBind` capture. Network egress (`Net.connect0`) intentionally remains outside Live Corridor's file-FD acquisition boundary (use Landlock TCP, `:portals:*`, or `CLONE_NEWNET`).

Syscall arguments, `dirfd`, and paths are kernel-authoritative (`USER_NOTIF` + `ID_VALID`), while Java frame descriptors captured from tracee TLS slots remain advisory (`policy_eligibility = false`). Unhooked JNI/FFM/native syscalls are still captured unconditionally with unknown stack origin.

## 3. Plan & Review (`corridor-plan`)

Compile the observational profile into a canonical, operator-reviewable `LiveCorridorPlan` v1 JSON using offline JDK 25 `java.lang.classfile` verification against the exact SHA-256-pinned JARs in `pinned-artifacts.json`:

```bash
java -cp /path/to/profiler-and-runtime-jars dev.mazewall.profiler.api.LiveCorridorCli corridor-plan \
  --profile /abs/path/to/profile.json \
  --artifacts /abs/path/to/pinned-artifacts.json \
  --out /abs/path/to/live-corridors.json
```

This step:
- Verifies every referenced JAR against its pinned SHA-256 before reading bytecode (zero classloading).
- Reports `stack_slot_diagnostics` (slot read health, torn/unavailable counts, and unknown-origin syscalls), `stack_slot_saturation=<counters>` in `review.txt`, `write_corridors: <count>` (highlighting `[WRITE]` corridors prominently), and `unmediated_by_live_corridor` so operators can inspect every write capability and gap before approving.
- Fails closed on non-zero `stack_slot_saturation`, `TornOrUnavailable` reads, or `ptrace_denied` unless `--allow-degraded-stack-slots` is explicitly passed.
- Atomically writes:
  - `live-corridors.json` (exact canonical JSON bytes, no trailing newline)
  - `live-corridors.json.sha256` sidecar
  - `live-corridors.json.review.txt` receipt ending with `review_sha256=<64-hex>`, binding the plan bytes to the exact review report (`SHA-256(plan_bytes || '\n' || review_body_bytes)`).

To re-verify an existing plan and its review receipt against the current `pinned-artifacts.json` without regenerating:

```bash
java -cp /path/to/profiler-and-runtime-jars dev.mazewall.profiler.api.LiveCorridorCli corridor-plan \
  --verify /abs/path/to/live-corridors.json \
  --artifacts /abs/path/to/pinned-artifacts.json \
  --verify-review
```

Both `corridor-plan` and `corridor-plan --verify` accept `--no-canonical-path`; `--verify` also accepts `--sha256-file <abs>` with or without `--artifacts`.

## 4. Seal & Launch (`corridor-seal`)

Build and stage the Live Corridor enforcement native binaries (`libmazewall_live_stack.so`, `libmazewall_manifest_probe.so`, and `SHA256SUMS`):

```bash
./gradlew :enforcer:distLiveCorridorNative
```

The staged artifacts live under `enforcer/build/distributions/live-corridor-native/`.

Approve the inspected review report by passing at least the first 12 lowercase hex characters of `review_sha256` to `corridor-seal`. Use `--dry-run` first to inspect the rendered `spec.conf` and canonical launch command without launching the probe JVM:

```bash
java -cp /path/to/profiler-and-runtime-jars dev.mazewall.profiler.api.LiveCorridorCli corridor-seal \
  --artifacts /abs/path/to/pinned-artifacts.json \
  --plan /abs/path/to/live-corridors.json \
  --approve-review <first-12-or-more-hex-of-review_sha256> \
  --target-main com.example.App \
  --target-agent /abs/path/to/enforcer/build/distributions/live-corridor-native/libmazewall_live_stack.so \
  --probe-agent /abs/path/to/enforcer/build/distributions/live-corridor-native/libmazewall_manifest_probe.so \
  --dry-run
```

Re-run without `--dry-run` to execute the probe JVM (`dev.mazewall.enforcer.api.execution.LiveCorridorProbeMain`) with `-agentpath:<probe-agent>=<spec.conf>`, verify any pinned `"native_agents"` `.so` digests in `--artifacts`, emit `distribution.v1` (`MAZEWALL-MANIFEST 2`, including the pinned `ARTIFACT file corridor_plan` row binding `live-corridors.json` under the same trust root as the code) and `startup-binding.v1` into `live_dir`, verify the emitted `corridor_plan` SHA-256 matches `--plan`, and print the exact canonical closed-grammar production launch command:

```bash
/abs/path/to/java \
  -XX:+DisableAttachMechanism \
  -XX:-EnableDynamicAgentLoading \
  -Xshare:off \
  -XX:-EnableJVMCI \
  --enable-native-access=dev.mazewall.platform \
  --illegal-native-access=deny \
  --sun-misc-unsafe-memory-access=deny \
  --module-path=/opt/lib/mazewall-platform.jar:/opt/lib/mazewall-enforcer.jar:/opt/lib/kotlin-stdlib.jar \
  --add-modules=dev.mazewall.enforcer \
  -agentpath:/abs/path/to/libmazewall_live_stack.so=live-stack=only,live-dir=/etc/mazewall/live \
  -cp /opt/app/app.jar \
  com.example.App
```

Any missing or mismatched JAR digest, tampered `review.txt`, short or mismatched `--approve-review`, unapproved corridor, symlink traversal, or virtual-thread entry (`ADR-003`) fails closed.

## 5. Post-Seal Lifecycle Commands

### Upgrade Check (`corridor-check-upgrade`)

100% offline compatibility check verifying an existing `live-corridors.json` against candidate pinned JARs and/or a target JDK `jrt:` image (exit `0` intact, `1` broken). Reports `ARTIFACT_SHA_CHANGED` as informational (re-seal required) without failing the structural check, and compares per-class `.class` SHA-256 digests when `--old-artifacts` is supplied:

```bash
java -cp /path/to/profiler-and-runtime-jars dev.mazewall.profiler.api.LiveCorridorCli corridor-check-upgrade \
  --plan /abs/path/to/live-corridors.json \
  --artifacts /abs/path/to/new-pinned-artifacts.json \
  --old-artifacts /abs/path/to/old-pinned-artifacts.json \
  --json
```

Supports `--pin-jar <[label=]jar>...`, `--java-home <abs>`, `--target-jdk-feature <int>` (for Multi-Release JAR resolution), and `--json`.

### Directional Diff (`corridor-diff`)

Capability-lattice directional diff keyed strictly on `(route, frames)` (`READ < APPEND_ONLY < WRITE` and `pathPrefixes` subsumption), comparing either two plans (`--candidate`) or a baseline plan against an observed staging profile (`--profile` + `--artifacts`):

```bash
java -cp /path/to/profiler-and-runtime-jars dev.mazewall.profiler.api.LiveCorridorCli corridor-diff \
  --baseline /abs/path/to/baseline-plan.json \
  --candidate /abs/path/to/candidate-plan.json \
  --fail-on-expansion \
  --fail-on-write-additions \
  --json
```

Exit `1` when any requested policy gate fires:
- `--fail-on-expansion` / `--fail-on-additions`: `ADDED`, `SCOPE_WIDENED`, `SCOPE_SHIFTED`, or `ENTRY_CHANGED`.
- `--fail-on-write-additions`: any `WRITE` or `APPEND_ONLY` addition, widening, or shift.
- `--fail-on-unmediated-drift`: observed non-open syscalls in `--profile` mode (fails closed on degraded stack-slot warnings unless `--allow-degraded-stack-slots` is passed).

### X-Ray Audit (`corridor-xray`)

Audits runtime profiles (`--profile`), sealed plans (`--plan`), or pre-flight entry points (`--entry`) without loading user code:

```bash
# Runtime native-bypass and shadow-dependency audit
java -cp /path/to/profiler-and-runtime-jars dev.mazewall.profiler.api.LiveCorridorCli corridor-xray \
  --profile /abs/path/to/profile.json \
  --artifacts /abs/path/to/pinned-artifacts.json \
  --fail-on-native-bypass \
  --json

# Plan MULTI_CALLSITE_ALIASING and pre-flight blocker scan
java -cp /path/to/profiler-and-runtime-jars dev.mazewall.profiler.api.LiveCorridorCli corridor-xray \
  --plan /abs/path/to/live-corridors.json \
  --artifacts /abs/path/to/pinned-artifacts.json \
  --fail-on-aliasing \
  --json
```

In profile mode, `unattributedEvents` are mapped strictly by origin (`UNKNOWN` → `NATIVE_BYPASS_IO`, filtering JVM bootstrap noise unless `--include-jvm-baseline`; `TORN_OR_UNAVAILABLE` → `DEGRADED_TELEMETRY`, never `NATIVE_BYPASS_IO`; `VIRTUAL_THREAD_UNSUPPORTED` → `VIRTUAL_THREAD_UNATTRIBUTED`; `AUXILIARY_MISMATCH` → `AUXILIARY_MISMATCH`), and captured stacks use secondary `jrt:/modules/*` lookup to separate `JDK_MODULE` from `UNPINNED_CLASS_IO`, `DEPENDENCY_SHADOW_IO` (with full JAR chain), and `DIRECT_APP_IO`. In plan/pre-flight mode, `MULTI_CALLSITE_ALIASING` flags caller→callee edges with `>= 2` invoke sites and reports exact line numbers, while bounded static BFS flags `invokedynamic`/reflection opaque frontiers, `<clinit>`, legacy `java.io` non-ASCII (`NestedOrCallback`), and `Thread.ofVirtual()` (`ADR-003`).
