# Portal Document Parser Demo (JDK-only)

A zero-framework reference demo showing how a plain JDK `com.sun.net.httpserver.HttpServer` isolates untrusted `ImageIO` parsing inside a strict Linux Process Portal worker JVM using:

- `Portals.isolate(...)` (no Gradle codegen plugin, no Spring/Quarkus/Micronaut dependency)
- `PortalBlob` (sealed `memfd` bulk payload transfer)
- `PortalScratchPolicy.EphemeralDir` (private `0700` temp directory deleted on worker retirement)
- `PortalRecyclePolicy.MaxCalls(100)` + `standbyWorkers = 1`
- Bounded HTTP request body (`413`) and concurrency (`429`) guards

## Run the tests

```bash
./gradlew :demos:portal-document-parser:check --console=plain
```

## Run the interactive server or one-shot demo

```bash
./gradlew :demos:portal-document-parser:run --args="--demo-once" --console=plain
./gradlew :demos:portal-document-parser:run --args="--port 8080" --console=plain
```

Endpoints:
- `POST /parse`: sends raw image bytes to the isolated worker (`200` parsed metadata, `422` malformed input or blocked escape, `502` worker crash recovered on next call, `504` monotonic timeout, `413` body too large, `429` concurrency limit reached).
- `GET /health`: returns `PortalServiceHealth` counters (`state`, `workerPids`, `spawnCount`, `retirementCount`, `crashCount`, `standbyHitCount`, `standbyMissCount`, `scaleFromZeroSpawnCount`, `deterministicRecycleCounts`).

Synthetic demo triggers (sent as request body prefix):
- `MAZEWALL-CRASH-DEMO`: halts the worker JVM (`137`) to prove fault isolation and automatic replacement.
- `MAZEWALL-TIMEOUT-DEMO`: sleeps `30 s` to prove broker monotonic deadline enforcement.
- `MAZEWALL-ESCAPE-DEMO`: attempts `/etc/passwd` read and `127.0.0.1:1` socket connect; Landlock + Seccomp block both.
