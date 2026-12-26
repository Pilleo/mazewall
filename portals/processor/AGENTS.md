# Portal annotation processor guidance

`:portals:processor` is the compile-time annotation processor for process portals, depending on `:portals:runtime`.

- Follow the shared broker/worker capability-FD and process-isolation invariants in [portals/runtime/AGENTS.md](../runtime/AGENTS.md).
- Read [docs/architecture/portals.md](../../docs/architecture/portals.md) before changing portal contract or code-generation rules.

Verification: `./gradlew :portals:processor:test`
