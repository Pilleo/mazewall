# Live Corridor Workflow Guide (Seed → Review → Enforce)

This guide walks through the end-to-end operator workflow for **Live Corridor** using a single pinned-JAR manifest (`pinned-artifacts.json`, schema `mazewall-artifacts/v1`). It pairs unprivileged **Architecture B** observation (`libmazewall_stack_slot.so` + `USER_NOTIF`) with offline `ADR-008` verification and fail-closed Live Corridor enforcement (`libmazewall_live_stack.so`).

For architecture and threat-model details, see:
- [jvmti-ebpf-and-live-corridor.md](../architecture/jvmti-ebpf-and-live-corridor.md)
- [proposal-jvmti-usernotif-hybrid.md](../architecture/proposal-jvmti-usernotif-hybrid.md)
- [ADR-008 (Observational Seeding of Live Corridor Plans)](../decisions/ADR-008-observational-seeding-of-live-corridor-plans.md)

## Shared Input: `pinned-artifacts.json`

Create one operator-owned manifest tying the entry point, data root, and SHA-256-pinned JARs together across all three stages. `module_path` must contain the three boot-layer modules (`helper`, `enforcer`, and `kotlin_stdlib`) required by `LiveCorridorBootstrap.renderProbeSpec(...)`:

```json
{
  "schema": "mazewall-artifacts/v1",
  "entry": "com.example.App#handle(Ljava/lang/String;)V",
  "read_root": "/srv/app/data",
  "module_path": [
    { "role": "helper", "path": "/opt/lib/mazewall-platform.jar", "sha256": "<64-char-lowercase-hex>" },
    { "role": "enforcer", "path": "/opt/lib/mazewall-enforcer.jar", "sha256": "<64-char-lowercase-hex>" },
    { "role": "kotlin_stdlib", "path": "/opt/lib/kotlin-stdlib.jar", "sha256": "<64-char-lowercase-hex>" }
  ],
  "class_path": [
    { "role": "app", "path": "/opt/app/app.jar", "sha256": "<64-char-lowercase-hex>" }
  ],
  "live_dir": "/etc/mazewall/live"
}
```

## 1. Seed (Unprivileged Observation)

Build and stage the Architecture B native slot agent (`libmazewall_stack_slot.so` + `SHA256SUMS`) from `:profiler`:

```bash
./gradlew :profiler:distStackSlotNative
```

The staged artifacts live under `profiler/build/distributions/stack-slot-native/`.

Run the target JVM in unprivileged Architecture B hybrid mode (`--mode jvmti-usernotif`), which pairs `libmazewall_stack_slot.so` seqlock TLS slots with `:profiler`'s `SUBPROCESS_USER_NOTIF` supervisor. All paths passed to `agent-run` must be absolute:

```bash
jvmti-ebpf-tools agent-run \
  --agent /abs/path/to/profiler/build/distributions/stack-slot-native/libmazewall_stack_slot.so \
  --artifacts /abs/path/to/pinned-artifacts.json \
  --mode jvmti-usernotif \
  --out /abs/path/to/profile.json \
  -- /abs/path/to/java -cp /opt/app/app.jar com.example.App
```

Alternatively, embed Architecture B directly from Kotlin/Java without `:profiler-jvmti-ebpf` using `:profiler`:

```kotlin
MazewallProfiler.profileProcess(
    command = listOf("/abs/path/to/java", "-cp", "/opt/app/app.jar", "com.example.App"),
    options = SubprocessProfileOptions.builder()
        .jvmtiStackSlotAgent(Path.of("/abs/path/to/libmazewall_stack_slot.so"))
        .build(),
)
```

> [!WARNING]
> **NIO vs legacy `java.io` file opens under Live Corridor enforcement.**
> Architecture B observes 15 native open bindings (the 12 NIO/socket/dispatcher bindings plus `java.io.FileInputStream.open0`, `java.io.FileOutputStream.open0`, and `java.io.RandomAccessFile.open0`) so legacy `java.io` opens are visible during profiling. However, **Live Corridor (`libmazewall_live_stack.so`) enforces NIO-only opens** (`Files.*` / `FileChannel` via `sun.nio.fs.UnixNativeDispatcher.open0`/`openat0`). Calls through legacy `java.io.FileInputStream`, `FileOutputStream`, or `RandomAccessFile` are reported as unmediated gaps during review and are denied with `EPERM` under Live Corridor enforcement.

Syscall arguments, `dirfd`, and paths are kernel-authoritative (`USER_NOTIF` + `ID_VALID`), while Java frame descriptors captured from tracee TLS slots remain advisory (`policy_eligibility = false`). Unhooked JNI/FFM/native syscalls are still captured unconditionally with unknown stack origin.

## 2. Review (Offline `ADR-008` Plan Compilation & Verification)

Compile the observational profile into a canonical, operator-reviewable `LiveCorridorPlan` v1 JSON using offline JDK 25 `java.lang.classfile` verification against the exact SHA-256-pinned JARs in `pinned-artifacts.json`:

```bash
jvmti-ebpf-tools corridor-plan \
  --profile /abs/path/to/profile.json \
  --artifacts /abs/path/to/pinned-artifacts.json \
  --out /abs/path/to/live-corridors.json
```

This step:
- Verifies every referenced JAR against its pinned SHA-256 before reading bytecode (zero classloading).
- Reports `stack_slot_diagnostics` (slot read health, torn/unavailable counts, and unknown-origin syscalls) alongside `unmediated_by_live_corridor` so operators can inspect every gap before approving.
- Writes exact canonical `live-corridors.json` bytes plus `live-corridors.json.sha256` sidecar.

To re-verify an existing plan against the current `pinned-artifacts.json` (and its `.sha256` sidecar, or an explicit `--sha256 <hex>` / `--sha256-file <path>`) without regenerating:

```bash
jvmti-ebpf-tools corridor-plan \
  --verify /abs/path/to/live-corridors.json \
  --artifacts /abs/path/to/pinned-artifacts.json
```

## 3. Enforce (`MAZEWALL-MANIFEST 2` & Confined Launch)

Build and stage the Live Corridor enforcement native binaries (`libmazewall_live_stack.so`, `libmazewall_manifest_probe.so`, and `SHA256SUMS`):

```bash
./gradlew :enforcer:distLiveCorridorNative
```

The staged artifacts live under `enforcer/build/distributions/live-corridor-native/`.

Generate the `spec.conf` input for `libmazewall_manifest_probe.so` directly from the same `pinned-artifacts.json` via `LiveCorridorBootstrap.renderProbeSpec(...)` so there is no manual hash copying or flag duplication. Then:

1. Run `libmazewall_manifest_probe.so` with the rendered `spec.conf` to emit the `MAZEWALL-MANIFEST 2` distribution and startup binding files inside `live_dir`.
2. Verify directory ownership, permissions, and pinned `live-corridors.json` SHA-256 digest (`LiveCorridorPlan.loadReviewed(...)`).
3. Launch the target JVM with `-agentpath:<abs>/libmazewall_live_stack.so=live-stack=only,live-dir=<abs>` and the strict boot-layer JPMS flags required by `ProductionDeploymentVerifier.observeV2`.

Any missing or mismatched JAR digest, unapproved corridor, symlink traversal, or virtual-thread entry (`ADR-003`) fails closed.
