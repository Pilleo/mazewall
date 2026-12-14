---
title: "Upgrade agentless Go toolchain to 1.27.5 and x/net to 0.64.0+ and gate govulncheck in CI"
severity: "HIGH"
status: "resolved"
priority: high
dependencies:
  - "issue-20261021-115502-293-require-path-gated-agentless-go-tests-and-vulnerab"
component: "profiler"
target_modules:
  - "profiler"
target_files:
  - ".github/workflows/ci.yml"
  - "profiler/hotspot-agentless/Makefile"
  - "profiler/hotspot-agentless/go.mod"
  - "profiler/hotspot-agentless/dependencies.lock.json"
  - "profiler/hotspot-agentless/README.md"
  - "profiler/experiments/hotspot-agentless/Makefile"
  - "profiler/experiments/hotspot-agentless/go.mod"
  - "profiler/experiments/hotspot-agentless/dependencies.lock.json"
  - "profiler/src/test/kotlin/io/mazewall/profiler/hotspot/HotSpotNativeAttachTest.kt"
  - "profiler/src/integrationTest/kotlin/io/mazewall/profiler/hotspot/HotSpotAcceptanceHarness.kt"
target_symbols: []
open_questions: false
---

# 🟠 [Severity: HIGH]: Upgrade agentless Go toolchain to 1.27.5 and x/net to 0.64.0+ and gate govulncheck in CI

**Context:**
While wiring `overlay-unit` into `profiler/hotspot-agentless/Makefile` for [issue-20261021-115502-293](issue-20261021-115502-293-require-path-gated-agentless-go-tests-and-vulnerab.md), note that both `profiler/hotspot-agentless/go.mod` and `profiler/experiments/hotspot-agentless/go.mod` currently pin `go 1.26.11` (used by `.github/workflows/ci.yml` via `go-version-file`). Running `govulncheck` locally with the host `go1.27.1` toolchain revealed two blockers preventing immediate CI gating in `.github/workflows/ci.yml`:
1. `govulncheck@v1.1.4` panics on Go 1.27 AST (`panic: unexpected expr: *ast.KeyValueExpr` in `x/tools@v0.29.0`).
2. `govulncheck@v1.11.0` runs cleanly and exits with status 3, reporting:
   - 15 Go standard library vulnerabilities under `go1.27.1` (fixed in `go1.27.2`–`go1.27.5`: `GO-2026-7052`, `GO-2026-7051`, `GO-2026-7049`, `GO-2026-7038`, `GO-2026-6859`, `GO-2026-6809`, `GO-2026-6617`, `GO-2026-6613`, `GO-2026-6611`, `GO-2026-6610`, `GO-2026-6608`, `GO-2026-6607`, `GO-2026-6605`, `GO-2026-6604`, `GO-2026-6603`).
   - 2 `golang.org/x/net@v0.60.0` vulnerabilities (`GO-2026-7052`, `GO-2026-7051`), fixed in `golang.org/x/net` `v0.64.0`+.

**Needed:**
1. Upgrade the Go toolchain version (`1.26.11` -> `1.27.5`+) and `golang@sha256` digest pins across `profiler/hotspot-agentless/go.mod`, `profiler/hotspot-agentless/dependencies.lock.json`, `profiler/hotspot-agentless/README.md`, `profiler/experiments/hotspot-agentless/go.mod`, and `profiler/experiments/hotspot-agentless/dependencies.lock.json` (and align stale `golang@sha256` image pins in `HotSpotNativeAttachTest.kt` / `HotSpotAcceptanceHarness.kt`).
2. Upgrade `golang.org/x/net` to `v0.64.0`+ across both `profiler/hotspot-agentless` and `profiler/experiments/hotspot-agentless` (and verify prepared overlay `go.mod` / `go.sum` if affected).
3. Update `GOVULNCHECK` / CI workflow in `.github/workflows/ci.yml` (and `profiler/hotspot-agentless/README.md`) to install `golang.org/x/vuln/cmd/govulncheck@v1.11.0` (or newer compatible version) and run `make -C profiler/hotspot-agentless vuln`.
4. Verify `make -C profiler/hotspot-agentless unit vuln`, `make -C profiler/experiments/hotspot-agentless unit`, and `./gradlew :profiler:test` pass cleanly with zero reported vulnerabilities.

## Resolution (Resolved)

1. Upgraded `profiler/hotspot-agentless/go.mod` and `profiler/experiments/hotspot-agentless/go.mod` (and corresponding `go.sum` entries without running `go mod tidy` so overlay sums remain intact) from `go 1.26.11` to `go 1.27.5` and `golang.org/x/net` from `v0.60.0` to `v0.65.0` (with transitive `x/{crypto,mod,sync,sys,term,text}` updates).
2. Updated the `golang@sha256` OCI index pin to `golang@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb` (`1.27.5-trixie`) across `profiler/hotspot-agentless/dependencies.lock.json`, `profiler/experiments/hotspot-agentless/dependencies.lock.json`, `profiler/experiments/hotspot-agentless/README.md`, `HotSpotNativeAttachTest.kt`, and `HotSpotAcceptanceHarness.kt`, and updated `profiler/hotspot-agentless/README.md` and `profiler/hotspot-agentless/patches/README.md`.
3. Gated `govulncheck@v1.11.0` (`make -C profiler/hotspot-agentless unit vuln GOVULNCHECK="$RUNNER_TEMP/go-bin/govulncheck"`) and pre-pulled `gadget_builder` on `unix:///var/run/docker.sock` inside `.github/workflows/ci.yml` (`core-quality`), and aligned `profiler/HOTSPOT_AGENTLESS.md`, `profiler/hotspot-agentless/README.md`, and `profiler/experiments/hotspot-agentless/README.md`.
4. Verified `govulncheck@v1.11.0` reports zero vulnerabilities on both `profiler/hotspot-agentless` and `profiler/experiments/hotspot-agentless` (`exit 0`), and `GOTOOLCHAIN=auto make -C profiler/hotspot-agentless unit`, `GOTOOLCHAIN=auto make -C profiler/experiments/hotspot-agentless unit`, and `./gradlew :profiler:test :profiler:compileIntegrationTestKotlin :profiler:ktlintCheck :profiler:detekt` all pass cleanly.

---
<!-- id: issue-20261214-172627-267-upgrade-agentless-go-toolchain-to-1-27-5-and-x-net  file: issue-20261214-172627-267-upgrade-agentless-go-toolchain-to-1-27-5-and-x-net.md -->
