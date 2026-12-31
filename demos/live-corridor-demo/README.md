# Live Corridor Demo (Zero-eBPF + Architecture B)

Runnable end-to-end demonstration of Mazewall's **zero-eBPF Live Corridor workflow** powered by Architecture B (`libmazewall_stack_slot.so` + `USER_NOTIF`):

1. **`artifacts-lock`** — pins the pure-JDK target JAR (`report-reader.jar`), module-path JARs (`platform`, `enforcer`, `kotlin-stdlib`), entry method, and read root to SHA-256 digests.
2. **`corridor-seed`** — runs `demo.corridor.ReportReaderApp` under `libmazewall_stack_slot.so` + `USER_NOTIF` (no eBPF, no root) to capture `OPEN0` and `OPENAT0` call corridors.
3. **`corridor-plan`** — compiles the seeded profile into a reviewed `live-corridors.json` plan with SHA-256 and review receipt sidecars, then verifies both (`--verify --verify-review`).
4. **`corridor-seal`** — renders `spec.conf` and either prints the canonical production launch command (`--dry-run`) or seals a live bundle and executes `LiveCorridorEnforcedRunner` under `libmazewall_live_stack.so`.

## Quickstart (unprivileged Linux, no eBPF, no root)

```bash
./gradlew :demos:live-corridor-demo:runLiveCorridorWalkthrough --console=plain
```

Run the demo's automated happy-path and fail-closed verification suite:

```bash
./gradlew :demos:live-corridor-demo:check --console=plain
```

## Full runtime enforcement (`CAP_CHECKPOINT_RESTORE`)

Run the end-to-end shell script:

```bash
./demos/live-corridor-demo/run-demo.sh
```

- When `/proc/self/map_files` is readable (`CAP_CHECKPOINT_RESTORE` available, e.g. inside the `mazewall-confined-ci` container), the script seals the live bundle with `corridor-seal` and launches `demo.corridor.LiveCorridorEnforcedRunner` under `libmazewall_live_stack.so`. It verifies:
  - `READ_REPORT` and `READ_REPORT_NOFOLLOW` succeed via `ADDFD_SEND`.
  - `UNENROLLED_HELPER`, `OUTSIDE_ROOT`, and `SYMLINK_ESCAPE` fail closed with `IOException`/`EPERM`.
- On unprivileged hosts without `CAP_CHECKPOINT_RESTORE`, the script executes Steps 1–3 for real, runs `corridor-seal --dry-run`, and prints the exact container command to run live enforcement.

## Module layout

- `src/app/java/demo/corridor/ReportReaderApp.java` — pure-JDK 25 target app (**zero** `dev.mazewall.*` imports), packaged into `report-reader.jar`.
- `src/main/kotlin/demo/corridor/LiveCorridorWalkthrough.kt` — unprivileged 4-step walkthrough using `LiveCorridorCli` commands.
- `src/main/kotlin/demo/corridor/LiveCorridorEnforcedRunner.kt` — runtime enforcement entrypoint under `libmazewall_live_stack.so`.
- `src/test/kotlin/demo/corridor/LiveCorridorDemoTest.kt` — happy-path and fail-closed negative tests (tampered JAR, tampered plan, wrong approval prefix).
- `run-demo.sh` — end-to-end script auto-detecting `CAP_CHECKPOINT_RESTORE`.
