# Guidelines for AI Coding Agents in mazewall-kernelhound-sbob

`:kernelhound-sbob` (JPMS `dev.mazewall.kernelhound.sbob`) is the experimental bridge compiling static SBoB effect sets, `SbobLibraryManifest`s, and Dependency X-Ray readiness verdicts into `:kernelhound` closed Policy ADTs (`DiskPolicy`, `NetworkPolicy`, `DescendantPolicy`, `ThreadLeakPolicy`) and reconciling live syscall observations against `SinkSiteManifest`s. It exports only `dev.mazewall.kernelhound.sbob.api`.

## Core invariants

- Keep `SbobEscapeAssertionError` extending `dev.mazewall.kernelhound.api.BridgeAssertionError` (never raw `AssertionError`) so it participates in exhaustive `when` over `ProfilerAssertionError`.
- Keep `SbobKernelHound` fail-closed (`allowIoUring(false)` by default, conservative `forbidDns(true)` when `JVM_EFFECT_NET_CONNECT_TCP` is absent).
- Depend on `:kernelhound` only through `dev.mazewall.kernelhound.api` and the qualified `dev.mazewall.kernelhound.spi` export; never import `dev.mazewall.kernelhound.internal.*`.
- Keep `when`/`switch` over sealed/enum types exhaustive without `else ->`.

## Verification

- `./scripts/gradlew-polite :kernelhound-sbob:test :kernelhound-sbob:detektMain :kernelhound-sbob:checkKotlinAbi`
