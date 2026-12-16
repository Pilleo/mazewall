# Reviewed Detekt warning inventories

Each `.txt` contains the complete normalized warning multiset from the previously reviewed
reports. The original reports were verified against all six SHA-256 fingerprints formerly in
`build.gradle.kts` before converting this inventory. No newly reported finding was adopted.

`detektWarningRatchet` ignores source line/column movement and XML whitespace, retains complete
multiline messages and duplicate findings, and prints every added or removed finding. Additions
fail verification. Reductions remain visible against the reviewed inventory; a lower total does
not authorize a different warning. The two existing platform reductions are deliberately retained
as reductions rather than absorbed into a new budget.

Update these files only from independently reviewed reports. A compatibility exception belongs
on the exact declaration with a rationale and a reviewed suppression entry, never in a larger
per-module warning allowance.

The review-hardening native/helper exceptions are individually documented in
[native-helper-exceptions.md](../native-helper-exceptions.md); their exact signatures are
manually selected in module baselines. These do not refresh or enlarge the warning inventories.

Pre-existing findings from the custom `mazewall.LongIfElseChain` and
`mazewall.EnumStateWithNullablePayload` rules (19 findings across `enforcer`, `platform`,
`portals-runtime`, and `profiler`) were independently reviewed and added to those inventories so
any future additions fail the ratchet while existing reductions remain visible.

During Phase 2A signal tuning, the inventories were refreshed from verified reports after disabling
duplicate `WildcardImport` warnings, excluding UAPI bitfield/constant tables from `MagicNumber`,
promoting zero-debt rules (`EmptyCatchBlock`, `ForbiddenImport`, `potential-bugs`, and
`coroutines` cancellation/finally checks) to `severity: error`, and adopting 61 existing
`CognitiveComplexMethod` (> 15) findings into the shrinking warning ratchet (197 total warnings
across `enforcer`, `platform`, `portals-runtime`, `portals-worker`, `portals-codegen`, and
`profiler`).
