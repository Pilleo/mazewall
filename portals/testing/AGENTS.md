# Portal testing harness guidance

`:portals:testing` is a test-only in-memory loopback harness for Portal contracts.

- Never depend on `:portals:testing` from `:portals:runtime` or expose it as a `PortalContainmentPolicy`.
- Exercise real `PortalCodec`, `PortalReplyBudget`, `PortalDeclaredExceptionMapper`, and `PortalHandlePin` paths over an isolated child `URLClassLoader` with zero OS process startup.
- Read `docs/architecture/portals.md` before changing loopback wire behavior or fault injection semantics.

Verification: `./gradlew :portals:testing:check`
