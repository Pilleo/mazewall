# Standalone Maven Portal Consumer Smoke Test

This fixture exercises zero-plugin `Portals.isolate` + `PortalBlob` and the build-agnostic JSR-269 `:portals:processor` (`@PortalContract` / `PortalContractProcessor`) using only published Maven artifacts (`dev.mazewall:portals-runtime`, `dev.mazewall:portals-worker`, `dev.mazewall:portals-processor`).

## Offline CI verification (`consumerCheck`)

`consumerCheck` stages all artifacts into a local Maven repository and verifies:
1. `verifyPortalMavenArtifacts`: checks every resolved artifact belongs to the staged candidate repository and validates `pom.xml` coordinates (`portals-runtime`, `portals-worker`, `portals-processor`).
2. `verifyProcessorRejection`: compiles `InvalidPathContract.java` with `PortalContractProcessor` and asserts compile-time rejection of `java.nio.file.Path`.
3. `runPortalMavenConsumer`: runs `PortalMavenConsumer` on strict Linux containment with `Portals.isolate` + `PortalBlob`, verifies SHA-256 output, checks `portal.health()`, and verifies physical worker exit.

## Standalone Maven usage

With a staged local repository (`-Dmazewall.version=<version>`), compile the contract/host sources with:

```bash
mvn -f tests/consumers/portal-maven/pom.xml -Dmazewall.version=0.1.0-ci compile
```

`PortalClasspath` automatically resolves the 5 trusted Mazewall worker runtime modules from `dev.mazewall:portals-worker` (`runtime` scope) and snapshots/pins the contract code source without any `-D*.workerClasspath` plumbing.
