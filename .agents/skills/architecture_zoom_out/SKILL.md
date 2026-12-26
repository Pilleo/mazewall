---
name: architecture_zoom_out
description: >
  Repeatable 4-zoom navigation protocol and 5-step Clean-Slate Rewrite architecture audit
  for Mazewall. Trigger on: zoom out, architecture audit, clean-slate rewrite,
  presentation map, sprawl ledger.
---

# Architecture Zoom-Out & Clean-Slate Rewrite Audit

Use this workflow to navigate Mazewall's 800-file codebase without drowning in class soup, repeat the multi-language rewrite audit over time, or prepare a 10-minute presentation. See [docs/architecture/zoom-out-guide.md](../../../docs/architecture/zoom-out-guide.md) for the full presentation playbook, Chesterton's Fence invariants, and 5-language portability matrix.

## 4-Zoom Progressive Disclosure (L0 -> L1 -> L2 -> L3)

1. **L0 — System Spine (30 sec):** Read [docs/architecture/overview.md](../../../docs/architecture/overview.md) for the 4 trust boundaries, module topology, and curated SVG index.
2. **L1 — Boundary Atlas (3 min):** Read [docs/architecture/atlas.md](../../../docs/architecture/atlas.md) (regenerate via `./gradlew updateArchitectureAtlas`; verified by `:verifyArchitectureAtlas`) for structural topology, JPMS exports, `main()` entrypoints, Seccomp composers, Landlock appliers, and `*Machine.kt` state machines. Run `./gradlew reportArchitectureMetrics` for volume metrics (module mass, `.api` lines, concepts, and package hotspots).
3. **L2 — Subsystem Specs (5 min):** Follow `AGENTS.md` `read_if` routing to the 1–2 relevant `docs/architecture/*.md` specs and `// @ref:` anchors.
4. **L3 — Live Code Microscope:**
   - If authenticated (`jbcontext status`), run one broad `jbcontext search "<intent>"` bootstrap, inspect the top hit, and narrow with `jbcontext search -p <dir> ...`.
   - Offline fallback (always works): run `ast-grep outline <dir> --items exports`, `./scripts/sg.sh` structural searches, or an ephemeral `codanna` disc under `build/scratch/`.

## 5-Step Repeatable Clean-Slate Rewrite Exercise

1. **Capture L1 Scorecard:** Run `./gradlew updateArchitectureAtlas` for structural changes and `./gradlew reportArchitectureMetrics` to inspect module LOC, `.api` lines, and package hotspots against the previous baseline.
2. **Write the Clean-Slate Ideal:** Forget the current code and sketch the minimal 5-box polyglot design (`linux-abi`, `policy-ir`, `sandbox`, `isolate`, `observe` + optional `lang-adapters`).
3. **Sort Into 3 Buckets:**
   - **Keep & Port** (universal Linux kernel contracts & verified algorithms)
   - **Fix & Do Not Port** (multi-generation leftovers, duplicated composers/executors, premature module splits)
   - **Host-Runtime Tax** (keep only in host language: class preloads, FFM `Layouts`, JDK exception regexes, Boot fat-JAR hashes)
4. **Chesterton's Fence Audit:** Before proposing any deletion, verify the target does not defend against a real kernel/runtime bug (see Top-10 checklist in `zoom-out-guide.md`).
5. **Naive-Reader / Naming Audit:** Read only `overview.md`, `security-model.md`, and top-level `.api` names; flag every colliding term, misleading class name, or duplicate entrypoint.
