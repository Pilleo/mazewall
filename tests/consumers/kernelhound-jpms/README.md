# KernelHound JPMS Consumer Gate

Minimal standalone Java 25 modular consumer verifying `dev.mazewall:kernelhound` on the module path
with optional `sbob` and `portal` modules absent:

- `module-info.java` declares only `requires dev.mazewall.kernelhound;`.
- Runs under `--enable-native-access=dev.mazewall.platform --illegal-native-access=deny`.
- Fails if any `WARNING: A restricted method` line is emitted or if `KERNELHOUND_JPMS_OK` is absent.
- Exercises both `ScopedProfiler` (Layer 1) and `KernelHound` (Layer 2) APIs.

## Invocation

```bash
./gradlew -p tests/consumers/kernelhound-jpms --no-configuration-cache \
  -PpreviewVersion=0.1.0-alpha.1 \
  -PpreviewRepository=/path/to/central-maven \
  -PpreviewJdk=25 \
  verifyKernelHoundJpms
```

Pass `-Dmazewall.preview.requireKernelHound=true` for strict mode (requires `ScopedProfiler.isSupported() == true`, uses `OnUnsupportedPlatform.FAIL_ALWAYS`, and verifies a positive-control violation raises `ProfilerAssertionError`).
