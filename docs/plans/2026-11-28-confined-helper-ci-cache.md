---
document_type: execution_plan
title: "Confined Helper CI Cache"
status: implemented_locally
base_revision: 64851f7029650cd4b8f38cdcc6f2e8aad1ab8458
scope: cicd
---

# Confined Helper CI Cache Implementation Plan

## Goal

Shorten the Confined Helper Kernel job by reusing the runner image and Gradle build inputs, and verify Core’s existing compilation cache on a real pull request.

**Approach** Measure the existing job first. Give the confined lane separate cache identities for its image and Gradle inputs. Keep the existing runner and receipt validator as the source of fresh kernel evidence.

**References** [Testing strategy](../internals/designs/core/testing-strategy.md), [CI workflow](../../.github/workflows/ci.yml), and [confined runner](../../scripts/run_confined_helper_tests.sh).

## Starting evidence

On PR #580, the latest manual run passed at `64851f702`. The aggregate gate finished in 16m53s versus 24m04s on the prior head’s first attempt. The confined job went from 7m40s to 10m49s. The summed XML times for the same 42 tests went from 120.65s to 160.92s. The latest receipt’s `build.log` also shows a fresh Gradle wrapper download. The remaining difference includes setup, build work and runner variance. Core’s dedicated PR compilation restore and save steps were skipped in both manual runs. [Current run](https://github.com/Pilleo/mazewall/actions/runs/46181547443) · [Prior attempt](https://github.com/Pilleo/mazewall/actions/runs/46166079602/attempts/1)

## Constraints

- Use JDK 25 and the existing rootful Docker runner. Preserve the pinned seccomp profile, namespace, capability, UID, mount and ownership checks, source and index digests, and cleanup receipts.
- Keep `:enforcer:integrationTest --rerun -PmazewallKernelLane=CONFINED`. Keep the validator’s freshness, suite identity and no-skip checks. A warm run must execute the current confined inventory, which was 42 tests at the baseline.
- Cache an allowlisted set of build inputs and eligible compilation outputs. Test results, receipts, checkout build directories, Gradle initialization and credential state stay outside the cache. Keep confined cache storage separate from Core and Podman.
- Preserve required check names, fail-closed aggregation, branch protections and default-branch-only publication. Scope PR cache writes to their validation context. Use trusted seeds for default-branch runs.

## Local implementation

The Confined Helper job now builds a dedicated image from a pinned Temurin JDK 25 digest. The image has Git and `setpriv` for the runner and Clang for the Profiler BTF metadata used by the test-health collector. The image archive and the Gradle input cache are separate. Both saves require successful fresh kernel verification. GitHub Actions records the cache and image step timings, and the confined runner attaches a Gradle profile when available.

The first cold diagnostic executed all 42 kernel tests with zero failures and zero skips. The overall build detected two setup problems, a missing Clang prerequisite and a Gradle cache predicate that captured the build script. The final implementation includes Clang and uses Gradle's built-in predicate. PR #579 has merged and PR #580 targets `master`, which enables the `pull_request` workflow for the cold and warm comparison and Core's PR-only cache validation. [Testing strategy](../internals/designs/core/testing-strategy.md) · [PR #579](https://github.com/Pilleo/mazewall/pull/579) · [PR #580](https://github.com/Pilleo/mazewall/pull/580)

### Local JDK 25 evidence

The dedicated image was 1.21 GB in Docker, compared with 2.84 GB for the general-purpose image. Its 283 MiB archive exported in 6.5 seconds and reloaded into the same local daemon in 2.5 seconds with the same immutable image ID.

Two separate clean checkouts ran the same source and exact image. The producer started with dependency data and a partial compilation cache from the first diagnostic. The replay copied only the four allowlisted paths from the successful producer into a separate empty Gradle home. Both receipts verified fresh results, stopped container state, ownership and source identity.

| Measure | Producer | Replay |
| --- | ---: | ---: |
| Container execution and receipt verification | 8m44s | 4m34s |
| Gradle task outputs restored | 7 | 15 |
| Enforcer main, test and integration Kotlin compilation | 99.6s | 1.9s |
| Kernel test task | 2m55s | 2m39s |
| Kernel test counts | 42 passed, 0 skipped | 42 passed, 0 skipped |

The profiles also recorded about 22–26 seconds of configuration and 0.4 seconds of dependency resolution in both runs. Both runs stored Gradle configuration-cache entries. The 4m11s improvement measures the replay of a populated local compilation cache. GitHub cache transfer, save, and end-to-end job time still need measurement on the same PR merge SHA.

`python3 scripts/test_confined_helper_ci.py` passed all 13 checks. The JDK 25 `checkCiCachePolicy buildLogicCheck` gate also passed, including cache policy mutations and TestKit cache reuse. The repository build wrapper passed BASELINE and CONFINED on JDK 25. The existing local host profile excluded the legacy CET demo test and its fixture compile.

## 1. Make the cost visible

**Files** [CI workflow](../../.github/workflows/ci.yml), [confined runner](../../scripts/run_confined_helper_tests.sh), [resource probe](../../scripts/ci_resource_probe.py), and [confined tests](../../scripts/test_confined_helper_ci.py).

- [ ] Add a test for the timing summary using synthetic step and Gradle logs. Cover missing reports and failed invocations. Missing timing is recorded as unavailable.
- [x] Split the workflow’s image preparation and confined test invocation into timed steps. Record cache restore/save bytes and wall time, image build or load, and container execution. Attach the timing summary to the existing evidence artifact on success and failure.
- [x] Capture wrapper download, configuration, dependency resolution, compilation task times and outcomes, and the test task duration. Use a detailed Gradle profile in a controlled diagnostic pair if the normal log lacks these breakdowns. Compare both sides with the same diagnostic flags and report overlapping phases separately. Keep Gradle’s bounded build log and fresh XML.
- [ ] Collect one cold control on the candidate revision with reuse disabled and retain its exact checkout SHA, runner image, JDK, image ID, cache keys, phase timings, and test inventory. Reuse the historical runs for context only.

## 2. Reuse the confined runner image

**Files** [CI workflow](../../.github/workflows/ci.yml), [confined Containerfile](../../infra/dev/Containerfile.confined), and [CI cache policy and fixtures](../../buildSrc/src/verification/kotlin/io/mazewall/build/CiCachePolicyTest.kt).

- [x] Add policy fixtures for an exact image cache key and for a missing, corrupt or mismatched archive. Cover a recipe or base-image change and keep the runner’s existing rejection of mutable image tags.
- [x] Restore a dedicated confined Docker image archive by an exact key containing the schema version, platform, Containerfile digest and pinned base image identity. Update the pinned digest to refresh installed packages. Check the archive digest before loading and compare the loaded image ID with the manifest before passing it to the runner. Build from the checked recipe on a miss or invalid entry.
- [ ] Save from the intended cache scope after successful lane verification and only on a miss. Measure load and extraction against rebuild cost. Keep this cache only if it saves time across repeat runs.

## 3. Reuse Gradle build inputs

**Files** [CI workflow](../../.github/workflows/ci.yml), [cache key helper](../../scripts/ci_cache_key.sh), [cache policy](../../buildSrc/src/main/kotlin/io/mazewall/build/CheckCiCachePolicy.kt) and its [fixtures](../../buildSrc/src/verification/kotlin/io/mazewall/build/CiCachePolicyTest.kt).

- [ ] Add a two-directory restore test. Populate dependency and compilation caches in the first caller-owned home, restore the allowlisted entries in a fresh home, and verify eligible work reports `FROM-CACHE`. Assert the confined test task still executes. Add key invalidation controls for wrapper, settings and module locks, verification metadata, build logic and image changes. Audit the existing shared helper’s input coverage before reusing it.
- [x] Keep the runner’s caller-owned Gradle home outside the checkout. Restore only the Gradle wrapper distribution, approved dependency cache directories, and eligible build cache entries. Bind the namespace to the image and relevant build inputs. Let Gradle fingerprint source and task inputs. Validate the restored directory’s ownership and layout before the container starts.
- [ ] Exercise a clean miss, a warm restore, and a rejected entry. Keep the test result and evidence directories outside both archives. Save only after the lane validates its fresh result. Compare net job time, including cache transfer and save.

## 4. Prove the real PR path and make the rollout decision

- [ ] Use a normal PR to a branch already selected by CI, such as `master` after the stacked prerequisite lands. Run on the actual candidate merge ref and record both the PR head SHA and checked-out merge SHA. If validation must occur while stacked, decide explicitly whether the CI branch filter should include that integration base. Keep publication triggers separate.
- [ ] Record a successful `pull_request` run and a same-merge-SHA retry that exercises Core’s existing compilation restore/save contract. Capture the cache path, key and restore result. If other Core archives already populate compilation outputs, attribute task hits to the dedicated cache with an isolated comparison before claiming incremental savings.
- [ ] Compare the confined cold and warm runs on the same revision and runner class. Record setup, transfer, compilation, fresh execution, overall wall time and runner minutes. A proposed threshold is at least one minute of net warm improvement, with a repeat if the difference is close or runner variance is high. Keep the faster measured configuration and record any remaining cost. Confirm the same test inventory, no skips, fresh XML, verified cleanup, and a green aggregate gate on both runs.
- [ ] Run `python3 scripts/test_confined_helper_ci.py`, `./gradlew checkCiCachePolicy buildLogicCheck`, and the repository build gate on JDK 25 after the implementation changes. Preserve the hosted run and artifact links in the [testing strategy](../internals/designs/core/testing-strategy.md). Land instrumentation, cache changes, and hosted evidence as independently reviewable commits.
