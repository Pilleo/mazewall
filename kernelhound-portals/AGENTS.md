# Guidelines for AI Coding Agents in mazewall-kernelhound-portals

`:kernelhound-portals` (JPMS `dev.mazewall.kernelhound.portals`) is the experimental bridge adapting `:portals:testing` `PortalLoopbackHarness` and `Capability.ReadFd` grants into `:kernelhound` closed Policy ADTs (`DiskPolicy`, `NetworkPolicy`, `DescendantPolicy`, `ThreadLeakPolicy`). It exports only `dev.mazewall.kernelhound.portals.api`.

## Core invariants

- Follow the universal void/`*Value` naming convention: `assertWorkerIoBoundary` / `assertWorkerIoBoundaryValue`, `assertTwoDomainIoBoundary` / `assertTwoDomainIoBoundaryValue`.
- Keep `PortalKernelHound` fail-closed: reject closed capabilities and missing, regular, symlinked, or bare-`/` scratch dirs.
- Depend on `:kernelhound` only through `dev.mazewall.kernelhound.api` and the qualified `dev.mazewall.kernelhound.spi` export; never import `dev.mazewall.kernelhound.internal.*`.
- Keep `when`/`switch` over sealed/enum types exhaustive without `else ->`.

## Verification

- `./scripts/gradlew-polite :kernelhound-portals:test :kernelhound-portals:detektMain :kernelhound-portals:checkKotlinAbi`
