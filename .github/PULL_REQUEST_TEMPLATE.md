## Summary
<!-- Briefly describe what this PR changes and why. -->

## Architecture & Docs (`read_if`)
- [ ] Consulted the matching `docs/architecture/` spec in `AGENTS.md` before modifying code
- [ ] Updated affected architecture docs / `read_if` specs in the same commit (or N/A)

## Zone 0 / API Impact
- [ ] Touches Zone 0 (`**/ffi/**`, `**/seccomp/**`, `**/landlock/**`, `**/supervisor/**`) — explain fail-closed / errno / carrier-thread invariants
- [ ] Public Kotlin API / ABI changed — updated `*.api` snapshots via `./gradlew updateKotlinAbi` (or N/A)

## Verification
<!-- Paste the commands run and their outcomes (e.g., `./gradlew :unitCheck`, `./gradlew kernelCheck`). -->
