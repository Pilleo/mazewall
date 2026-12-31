# OSS Bug-Hunt Findings (Tier 5: Spring AI 2.1.1, MCP & `:sbob:core` X-Ray)

Status: research note (`last_verified: 2026-12-31`).

This note records live-reproduced Tier 5 findings across Spring AI `2.1.1`, the MCP Java SDK (`mcp-core:2.2.1` + `mcp-spring-webflux:2.1.1`), Netty `4.2.22.Final` Epoll, ONNX Runtime `1.21.1` / DJL Tokenizers `0.36.0` / JNA `5.17.0`, the 124-JAR `:sbob:core` X-Ray scan at `-Xmx512m` (`SpringAiXrayHuntTest`), the zero-Mazewall reproduction check, and two supporting local Mazewall fix branches. Earlier findings live in [`oss-bug-hunt-findings-tier1-tier2.md`](oss-bug-hunt-findings-tier1-tier2.md), [`oss-bug-hunt-findings-tier3.md`](oss-bug-hunt-findings-tier3.md), and [`oss-bug-hunt-findings-tier4.md`](oss-bug-hunt-findings-tier4.md); target-class recipes and observability ceilings remain in [`testing-profiler-target-strategy.md`](testing-profiler-target-strategy.md).

## 1. Scope, Environment & Methodology

- **Host environment:** Linux `6.18.65 x86_64` (no `CONFIG_SECURITY_LANDLOCK`; tests pass `-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true`), OpenJDK `25.0.5.1` (`25.0.5.1+2-1-24.04.1-Ubuntu`), Ubuntu glibc `2.39`, `cpus=4`.
- **Zero-publish composite harness:** Standalone Gradle project (`spring-ai-tier5-harness`) under gitignored `build/scratch/oss-hunt/harness/`, substituting `io.mazewall:testing` → `:testing` and `io.mazewall:sbob-core` → `:sbob:core` via `includeBuild("/home/antigravity/Pilleo/mazewall")`; resolves **124** pure Spring AI `2.1.1` runtime JARs (`springAiDepsOnly`, excluding Mazewall and JUnit) via `GoogleMavenCentralMirror` (`https://maven-central.storage-download.googleapis.com/maven2/`). `mavenLocal()` is absent and zero `publish*` tasks were executed.
- **Key resolved runtime artifacts** (from `build.gradle.kts` and `build/scratch/oss-hunt/harness/build/spring-ai-runtime-jars.txt`):
  - `org.springframework.ai:spring-ai-bom:2.1.1` (`spring-ai-starter-mcp-client-webflux`, `spring-ai-model`, `spring-ai-client-chat`, `spring-ai-openai`, `spring-ai-transformers`, `mcp-spring-webflux:2.1.1`)
  - `org.springframework.boot:spring-boot-dependencies:4.2.1` (`spring-boot-starter-webflux:4.2.1`, Spring Framework `7.1.1`)
  - `io.modelcontextprotocol.sdk:mcp-core:2.2.1` (plus `mcp:2.2.1`, `mcp-json-jackson3:2.2.1`)
  - `io.netty:netty-transport-native-epoll:4.2.22.Final:linux-x86_64` (and Netty `4.2.22.Final`)
  - `com.microsoft.onnxruntime:onnxruntime:1.21.1` (`130.55 MB` / `136,888,228` bytes)
  - `com.openai:openai-java-core:4.101.0` (`71.45 MB` / `74,924,097` bytes, `36,694` `.class` entries)
  - `ai.djl.huggingface:tokenizers:0.36.0` (`17.85 MB`), `ai.djl.pytorch:pytorch-engine:0.36.0` (`0.09 MB`)
  - `net.java.dev.jna:jna:5.17.0`, `io.projectreactor:reactor-core:3.9.1`, `io.projectreactor.netty:reactor-netty-http:1.4.1`, `org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.11.0` (test-only, excluded from the 124 runtime JARs: `org.junit:junit-bom:6.1.3`)
- **Upstream citations & external filing:** `build/scratch/oss-hunt/repos/` is absent in this checkout, so **no** pinned upstream `file:line` citations are claimed. Class/method mechanics cited for `WebFluxSseClientTransport`, `StdioClientTransport`, and `ResourceCacheService` were inspected with `javap` against the cached Maven Central JARs. No external GitHub issues or PRs were filed during this run.
- **Supporting local Mazewall fix branches** *(not yet pushed or merged at the time of writing due to a GitHub CLI auth 401 gate)*:
  - **PR 1** (`fix/testing-negative-sockfd-probe`, commit `d5ddfc70`; 5 files, `+283/-52`): filters 32-bit C `int sockfd < 0` `-EBADF` capability probes in `:testing` `IoBoundary` (`FD_SOCKET_PROBE_SYSCALLS` — 11 FD-taking socket syscalls excluding `SOCKET`/`SOCKETPAIR`, `isNegativeSockFdCapabilityProbe` in `IoBoundaryEffectRules.kt`, short-circuit in `IoBoundaryCompanionInspection.kt`; tests in `NegativeSockFdCapabilityProbeTest.kt` and `TestProfilerJvmEffectParityKernelTest.kt`; doc update in `docs/architecture/proposal-testing-profiler.md`).
  - **PR 2** (`fix/sbob-xray-streaming-large-jars`, commits `32179434` + `d3f1ce80`):
    - `32179434` (15 files, `+3,562/-409`): streams large disk archives (`DiskZipHygieneStreamer`, `DiskBackedClassByteMap`, `XrayStreamingArchiveReader`, `XrayStreamingPartition`, header-only `NativeLibraryClassifier.isXrayNativeLibraryHeader`, `XrayZipFallbackReader.streamBoundedZipFallback` + single-open SHA-256) and bounds `HierarchyIndex` `ClassModel` retention.
    - `d3f1ce80` (20 files, `+485/-182`): adds `classFlags` + O(1) header lookups in `HierarchyIndex`, caps caches (`MAX_MODEL_CACHE_ENTRIES = 512`, `methodResolutionCache` LRU `16_384`, removed permanent `methodSignaturesCache`), makes `XrayUrlSinkClassifier` slice context lazy (`recordGraphDetails` flag), omits `witnessParents`/`witnessParentLines` for root entries in `RtaPassRunner`, switches to `LinkedHashSet` + `sortVisitedMethods`, adds `chunkSize = 8 * 1024` for single-class reads, and handles nested manifest `> 4 MiB` + loader `Main-Class` preservation on fallback fat JARs with skipped loaders (e.g., `<custom>/module-info.class`-only) + `baos.reset()`.
  - **Temporary local verification merges:** `verify/pr1-pr2-tier5` merged `d5ddfc70` + `d3f1ce80` over `master` (`a7010204`) as `d3cdfc1d` (and earlier `b9576b96` prior to `d3f1ce80`); the temporary branch was deleted after verification.
- **Evidence provenance:** Four JUnit XML artifacts remain on disk under `build/scratch/oss-hunt/harness/build/test-results/` and are tagged **(XML on disk)** below:
  - `SpringAiMcpHuntTest.xml` — `d3cdfc1d`, `2026-12-31T18:23:12Z` (`5/5` pass)
  - `SpringAiXrayHuntTest.xml` — `d3cdfc1d`, `2026-12-31T18:20:59Z` (`1/1` pass, Run 2)
  - `SpringAiNativeLoadHuntTest.xml` — `b9576b96`, `2026-12-31T18:00:21Z` (`1/1` pass)
  - `SpringAiZeroMazewallReproTest.xml` — `b9576b96`, `2026-12-31T18:03:07Z` (`3/3` pass)
  - Outputs from earlier runs whose XMLs were subsequently overwritten (prior `b9576b96` `SpringAiMcpHuntTest` Run 2 at `17:59:42Z`, `SpringAiXrayHuntTest` Run 1 on `d3cdfc1d`, pre-`d3f1ce80` baseline after `32179434` only, and `SpringAiStreamingHuntTest` / `SpringAiTransformersHuntTest` from `b9576b96` `17:59:56Z`–`18:03:07Z`) are tagged **(session log; XML overwritten)** below.

---

## 2. Live Spring AI 2.1.1 & MCP Probe Results

`SpringAiMcpHuntTest` (`5/5`) verified **2/2** across `b9576b96` (session log) and `d3cdfc1d` (XML on disk). Other probes in this table record their latest `b9576b96` outputs and any earlier Run 1 deltas explicitly.

| Probe | Target & Mechanism | Status & Source | Exact Live Output & Mazewall Primitive | Verified Bytecode / Test Notes |
| --- | --- | --- | --- | --- |
| **T5-1-PR1-probe** | Netty `4.2.22.Final` cold `Epoll.isAvailable()` under `forbidDatagramSockets(true)` | **PASS (2/2)** (`d3cdfc1d` XML on disk + `b9576b96` session log) | `epollAvailable=true, totalDatagramViolations=3, sendmmsgFalsePositives=0, realSocketDgram=3` (`socket(SOCK_DGRAM)` on `AF_INET`/`AF_INET6` from `NetworkInterface.getAll` and `AF_INET` from `io.netty.channel.epoll.Native.isSupportingUdpSegment`). | Confirms PR 1 eliminates `sendmmsg(-1)` false positives without suppressing real `socket(SOCK_DGRAM)` probes. |
| **T5-1A** | Negative control: WebFlux SSE `take(1)` after warmup (`forbidExternalNetwork`, `forbidDnsLookups`, `forbidDatagramSockets`, `forbidFdLeaks`) | **PASS (2/2)** (`d3cdfc1d` XML on disk + `b9576b96` session log) | `epollAvailable=true, firstEvent=hello-1, requests=2, forbidDatagramSocketsFalsePositives=0, fdLeaks=0`. | Warms Netty DNS / `NetworkInterface` / Epoll pool before opening the negative-control boundary. |
| **T5-1B-cancel** | `WebFluxSseClientTransport` (`mcp-spring-webflux:2.1.1`) mid-handshake SSE `connect().subscribe()` then `dispose()` | **REPRO (2/2)** (`d3cdfc1d` XML on disk + `b9576b96` session log) | `epollAvailable=true, acceptCount=1, datagramViolations=0, unixViolations=0, fdLeakViolations=2, serverSocketReadProbe=-999 (-999=stillOpen)`. `d3cdfc1d` leaked `fd=204` (`socket:[3861491]`) and `fd=205` (`socket:[3864655]`). | `javap` confirms `connect(...)` stores `inboundSubscription` and returns `messageEndpointSink.asMono().then()` with no cancel hook disposing `inboundSubscription`. *Caveat:* an isolated filtered run skipping `T5-1A` tripped 4 real `socket(SOCK_DGRAM)` calls + `timerfd`/`eventfd`/`eventpoll` leaks from lazy Netty Epoll pool init (`0` `sendmmsg` false positives). |
| **T5-1B-storm** | `McpClient.async(WebFluxSseClientTransport)` abrupt chunked SSE drop (no terminal `0\r\n\r\n`) + `client.close()` | **REPRO (2/2)** (`d3cdfc1d` XML on disk + `b9576b96` session log) | `totalSseAccepts=14, stormDuring500msOpen=13, stormDuring1000msPostClose=1, postCloseSseAccepts=1, inboundActiveBeforeClose=true, threadsBefore=27, threadsAfter=30, boundaryViolations=[]`; `daemonThreads=[boundedElastic-1, boundedElastic-evictor-1, reactor-http-epoll-1..4]`. | `javap` on `mcp-spring-webflux:2.1.1` shows `WebFluxSseClientTransport.eventStream()` uses `Flux.retryWhen(Retry.from(...))` whose `inboundRetryHandler` (`lambda$new$7`) checks `volatile boolean isClosing`, then emits `sink.next(signal)` immediately on any `IOException` — zero backoff and zero retry cap. (Note: `T5-1B-storm` calls `client.close()`, which delegates to `McpTransport.close()` → `closeGracefully().subscribe()` without blocking; `finally` calls `closeGracefully().block()`.) |
| **T5-1C** | Known `#4694` `StdioClientTransport` (`mcp-core:2.2.1`) with `SIGTERM`-ignoring Python child | **REPRO (2/2)** (`d3cdfc1d` XML on disk + `b9576b96` session log) | `d3cdfc1d`: `childPid=2114873, closeGracefullyCompleted=false, aliveAfterCloseGracefullyTimeout=true, fdCountBefore=216, fdCountAfter=216, fdDelta=0, violations=[ORPHANED_SUBPROCESS (scope-close) ... ppid=2114764]`. Earlier `b9576b96` Run 2: `childPid=2092721`, same outcome. | `closeGracefully()` timed out at `500ms` leaving the child alive (`ORPHANED_SUBPROCESS`); no parent FD delta (`fdDelta=0`) was observed despite the test name mentioning unclosed pipes. |
| **T5-2A** | Known `#7715` `RestClient` (`SimpleClientHttpRequestFactory`) inside `ChatClient` + `OpenAiChatModel` + `FunctionToolCallback` tool loop | **REPRO** (`b9576b96` session log; XML overwritten) | `vtCaught=false`; platform carrier `ForkJoinPool-99-worker-1` caught `BLOCKING_POLL_ON_NONBLOCKING_THREAD=3` (`syscall=poll`, `sun.nio.ch.Net.poll` ← `sun.net.www.http.HttpClient.parseHTTPHeader:803`), `backendHttpRequests=2, toolCalls=2`. | Virtual thread `vt-chat-caller` did not trigger; the blocking `SimpleClientHttpRequestFactory` poll surfaced on the named platform carrier thread under `assertNonBlockingThreads`. |
| **T5-2B** | Known `#5035` `ToolCallAdvisor` (`org.springframework.ai.chat.client.advisor.ToolCallAdvisor`, extending `ToolCallingAdvisor` in `2.1.1`) streaming with blocking `FunctionToolCallback` (`Mono.fromCallable { RestClient... }.block()`) | **MEASURED** (`b9576b96` session log; XML overwritten) | Offloaded to `boundedElastic-2` (`virtual=false`), caught `BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD=77` (`syscall=newfstatat`, `java.net.NetworkInterface.<clinit>` ← `NetUtilInitializations.networkInterfaces:74`), `rounds=2, chunks=[done-stream]`. | Note scope accurately: this test uses a `fakeChatModel` + `ChatClient.stream()` with `ToolCallAdvisor` (`adviseStream`) + a `FunctionToolCallback` invoking `Mono.block()` + `RestClient` (it does **not** exercise `AsyncMcpToolCallback*` directly). The 77 caught events came from lazy `NetworkInterface` initialization on `boundedElastic-2` rather than the HTTP `.block()` call itself. |
| **T5-2C** | `FunctionToolCallback` calling `Files.writeString` under `IoBoundarySpec.forbidDiskWritesOnly(true)` | **REPRO** (`b9576b96` session log; XML overwritten) | `caught=true, hasForbidDiskWrite=true, toolInvoked=true, fileExists=true, rounds=2, content=wrote, rules=[FORBID_DISK_WRITE], syscall=openat`. | Confirms `assertIoBoundary` detects host disk writes performed inside a Spring AI tool callback invocation. |
| **T5-3B** | ONNX Runtime `1.21.1` native `futex` (`intraOp=1`, `interOp=1`) + bundled `HuggingFaceTokenizer` (`0.36.0`) vs. JFR monitors (`4` workers, `1` warmup, `3` measured) | **MEASURED** (`b9576b96` session log; XML overwritten) | Run 2: `futexWaitCount=4, perWorker={2092946=1, 2092947=0, 2092948=2, 2092949=1}, wallMs=10.35, cpuMs=6.89, offCpuMs=3.46, jfrMonitorEnter=49, jfrMonitorWait=15, procThreadsBefore=39, procThreadsAfter=43`. Run 1: `futexWaitCount=10, wallMs=17.39, cpuMs=7.23, offCpuMs=10.16, jfrMonitorEnter=51, jfrMonitorWait=18`. | Bundled `onnx/all-MiniLM-L6-v2/model.onnx` in `spring-ai-transformers-2.1.1.jar` is a `133`-byte Git LFS pointer (`size 90387630`), while `tokenizer.json` (`711,661` bytes) is bundled directly. Offline test runs a synthetic protobuf `MatMul(x, x)` `float32[128,128]` ONNX model + real `HuggingFaceTokenizer`. Unlike Tokio in Tier 4, JFR monitors were non-zero (`49–51` enter, `15–18` wait) alongside native `futex` waits (`4–10`) and `+4` native threads (`39 → 43`). |
| **T5-3C** | Negative control: `ResourceCacheService` with `SyscallFault` `connectToPort` `ECONNRESET` (`maxInjections=1`, `requireMatched=true`) | **CLEAN** (`b9576b96` session log; XML overwritten) | `faultValue=error:IllegalStateException, injected=1, httpRequests=0, thrown=java.lang.IllegalStateException:Failed to cache the resource: URL [http://127.0.0.1:40149/model.onnx], cachedFilesAfterFault=[]`. | `javap` confirms `getCachedResource` reads `StreamUtils.copyToByteArray(...)` completely before calling `FileCopyUtils.copy(...)`, preventing partial cache files on fault. |
| **T5-3A-fresh** | Cold native loads in fresh child JVM (`TransformersEmbeddingModel`, `OrtEnvironment`, `tokenizers` `LibUtils`, `JNA`) under `forbidNativeLibraryLoads(true)` + `allowFileBackedMmap(false)` | **REPRO** (`b9576b96` XML on disk) | `outcomes=[TransformersEmbeddingModel=ok, OrtEnvironment=ok(1.21.1), TokenizersLibUtils=ok, JNA=ok(ptr=8)], totalViolations=38, forbidNativeLibraryLoad=37, unobservableFileBackedMmap=1` (`~/.cache/JNA/temp/jna15556599897398656642.tmp`). | Breakdown of the 37 `openat` `FORBID_NATIVE_LIBRARY_LOAD` events: `libonnxruntime.so` (`3`), `libonnxruntime4j_jni.so` (`3`), `libdl.so.2` (`5`), `librt.so.1` (`2`), `libpthread.so.0` (`2`), `libcudart.so` search probes (`20`), `libtokenizers.so` (`2`). *Diagnostic quirk:* all 37 print `path=null` (`fdMetadata?.path`) while `detail` holds the full resolved path. |

---

## 3. `:sbob:core` 124-JAR X-Ray Scan at `-Xmx512m` (`SpringAiXrayHuntTest`)

`SpringAiXrayHuntTest` ran `DependencyXrayScanner.scanJar(...)` across all **124** resolved Spring AI `2.1.1` runtime JARs under `maxHeapSize = "512m"`, with an isolated `pytorch-engine-0.36.0.jar` precheck before `openai-java-core-4.101.0.jar` to separate standalone failures from cascading heap exhaustion.

| Run / Build | Result | Elapsed | Peak Sampled / End Heap | `onnxruntime-1.21.1.jar` (`130.55 MB`) | `openai-java-core-4.101.0.jar` (`71.45 MB`, `36,694` classes) | `pytorch-engine-0.36.0.jar` (`0.09 MB`) | `tokenizers-0.36.0.jar` (`17.85 MB`) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Pre-`d3f1ce80` baseline** (`32179434` only; session log) | `123/124` pass (`openai-java-core` OOM `2/2`) | `openai`: `144–151s` to OOM | `507.7 MB` at OOM | `~3.2s`, `heapAfter=61.8MB` | **OOM (`2/2`)** at `507.7MB` | Not listed in baseline summary | `~0.6s` |
| **`d3cdfc1d` Run 1** (session log; XML overwritten) | **`124/124` (`failures=0`)** | `90,731 ms` | `449.2 MB` / `61.7 MB` | `3,105 ms`, `27.7 → 56.7 MB`, `COMPLETE_WITH_STATIC_LIMITATIONS` | `43,616 ms`, `27.7 → 449.2 MB`, `PARTIAL_UNVERIFIED` | Precheck: `1,657 ms` (`128.7 MB`); loop: `90 ms`, `27.7 → 51.7 MB`, `COMPLETE_WITH_STATIC_LIMITATIONS` | `609 ms`, `27.7 → 61.7 MB`, `COMPLETE_WITH_STATIC_LIMITATIONS` |
| **`d3cdfc1d` Run 2** (XML on disk) | **`124/124` (`failures=0`)** | `92,576 ms` | `475.5 MB` / `62.8 MB` | `3,175 ms`, `27.8 → 57.8 MB`, `COMPLETE_WITH_STATIC_LIMITATIONS` | `44,128 ms`, `27.8 → 475.5 MB`, `PARTIAL_UNVERIFIED` | Precheck: `1,729 ms` (`130.3 MB`); loop: `79 ms`, `27.8 → 52.8 MB`, `COMPLETE_WITH_STATIC_LIMITATIONS` | `603 ms`, `27.8 → 62.8 MB`, `COMPLETE_WITH_STATIC_LIMITATIONS` |

Aggregate metadata flags (identical across both `d3cdfc1d` runs, `artifacts=1` for each of the four highlighted JARs):

- `shadedOrJarId=3` (`jar:` ID or `SHADED_OR_UNIDENTIFIED_ARTIFACT`)
- `nullVersion=8` (`a.version == null`)
- `nativeOrFfi=16` (`NATIVE_OR_FFI_CODE` or non-empty `bundledNativeLibraries`)
- `envAndNetExfil=9` (`ENV_AND_NET_EXFIL_PAIR`), `envAndExec=4` (`ENV_AND_EXEC_PAIR`), `envAndBoth=4`

**Residual headroom observation:** `d3f1ce80` eliminated the `openai-java-core-4.101.0.jar` OOM (`2/2` pass in `43.6–44.1s`, down from OOM at `144–151s`), and post-scan heap drops cleanly back to `61.7–62.8 MB` by `tokenizers-0.36.0.jar`. However, `openai-java-core-4.101.0.jar` still peaked at `449.2–475.5 MB` of `512.0 MB` and emitted `completeness=PARTIAL_UNVERIFIED`, so larger generated SDK JARs remain near the `512 MB` ceiling.

---

## 4. Honest Severity & Blast-Radius Evaluation

- **High:**
  - **`WebFluxSseClientTransport` (`mcp-spring-webflux:2.1.1`) zero-backoff, uncapped `Retry.from` reconnect storm (`T5-1B-storm`):** Abrupt chunked SSE drops trigger immediate retries (`13` SSE accepts in `500ms` open — `1` initial + `12` reconnects; `1` post-`close()`), risking thundering-herd reconnect storms against degraded MCP servers.
  - **`WebFluxSseClientTransport` (`mcp-spring-webflux:2.1.1`) mid-handshake cancel leak (`T5-1B-cancel`):** Disposing `connect()` leaves `inboundSubscription` active and the server-side SSE socket open (`serverSocketReadProbe=-999`, `2` leaked socket FDs in Mazewall), leaking connections on timed-out or canceled handshakes.
  - **`StdioClientTransport` (`mcp-core:2.2.1`, known `#4694`, `T5-1C`):** A `SIGTERM`-ignoring child survives `closeGracefully()` timeout (`500ms`, `closeGracefullyCompleted=false`), leaving an orphaned subprocess (`ORPHANED_SUBPROCESS`).
- **Medium:**
  - **`RestClient` (`SimpleClientHttpRequestFactory`) blocking inside `ChatClient` tool loop (`#7715`, `T5-2A`):** Blocks platform carrier thread with `poll` (`BLOCKING_POLL_ON_NONBLOCKING_THREAD=3`), risking carrier starvation if synchronous tools execute on non-blocking threads.
  - **Cold native extraction & `mmap` footprint (`T5-3A-fresh`):** `onnxruntime:1.21.1` extracts/loads `libonnxruntime.so` and `libonnxruntime4j_jni.so` under `/tmp/onnxruntime-java*/` and probes 20 `libcudart.so` paths; `tokenizers:0.36.0` loads `~/.djl.ai/tokenizers/.../libtokenizers.so`; `jna:5.17.0` maps `~/.cache/JNA/temp/jna*.tmp` (`UNOBSERVABLE_FILE_BACKED_MMAP=1`). Strict read-only `/tmp` or `noexec` policies must account for these paths.
  - **Mazewall `:sbob:core` OOM before `d3f1ce80` (fixed on local branch `fix/sbob-xray-streaming-large-jars`):** `openai-java-core-4.101.0.jar` (`71.45 MB`, `36,694` classes) OOM'd `2/2` at `-Xmx512m` even after `32179434`; after `d3f1ce80`, `openai-java-core` passes `2/2` but still finishes with `PARTIAL_UNVERIFIED` at `449.2–475.5 MB`.
- **Low / Operational Hygiene:**
  - **`FORBID_DATAGRAM_SOCKET` false positives from `-EBADF` capability probes (fixed on local branch `fix/testing-negative-sockfd-probe`):** Eliminated `sendmmsg(-1)` false positives under cold Netty Epoll initialization without masking genuine `socket(SOCK_DGRAM)` calls.
  - **`ToolCallAdvisor` streaming probe (`#5035`, `T5-2B`):** Executed tool work on `boundedElastic-2`; caught `77` `newfstatat` events from lazy `NetworkInterface` init, not an event-loop `.block()` trap.
  - **`ResourceCacheService` fault handling (`T5-3C`):** Clean — buffers in memory (`copyToByteArray`) before writing, leaving `0` partial files on injected `ECONNRESET`.
  - **Offline LFS pointer in `spring-ai-transformers-2.1.1.jar` (`T5-3B`):** Bundled `model.onnx` is a `133`-byte Git LFS pointer (`size 90387630`), so offline deployments/tests cannot load default MiniLM weights from the JAR without fetching external model artifacts.
  - **`FORBID_NATIVE_LIBRARY_LOAD` `fdMetadata.path=null` quirk (`T5-3A-fresh`):** All 37 violations print `path=null` while `detail` carries the full resolved path; consumers inspecting `fdMetadata.path` instead of `detail` miss the path.

---

## 5. Zero-Mazewall Comparison (`SpringAiZeroMazewallReproTest`)

`build/scratch/oss-hunt/harness/src/springAiTest/kotlin/oss/hunt/springai/SpringAiZeroMazewallReproTest.kt` has zero Mazewall imports or API usages (the sole `rg "io\.mazewall|TestProfiler"` match is its KDoc comment), and `build.gradle.kts` explicitly filters all Mazewall/`sbob-*` JARs out of the `springAiZeroMazewallTest` classpath. Results below are from the on-disk XML (`b9576b96`, `2026-12-31T18:03:07Z`, `3/3` pass; `T5-1C` and `T5-2A`/`T5-2B`/`T5-2C` did not have dedicated zero-Mazewall test methods in this harness).

| Probe | Zero-Mazewall Output (XML on disk) | Class | Notes vs. Mazewall (Section 2) |
| --- | --- | --- | --- |
| **ZM-T5-1B-cancel** | `inboundStillActive=true, serverReadProbe=-999 (-999=stillOpen), accepts=1` | **Easy** | Reproduces deterministically without Mazewall, though checking `inboundSubscription` requires reflection; Mazewall catches the 2 leaked socket FDs (`FD_LEAK_DETECTED`) directly with zero reflection. |
| **ZM-T5-1B-storm** | `totalSseAccepts=8, during500msOpen=7, during1000msPostClose=1, postCloseSseAccepts=1` | **Easy** | Reproduces deterministically without Mazewall (`8` accepts vs. `14` in `T5-1B-storm`, timing variance). Mazewall adds `forbidExternalNetwork` / `forbidDatagramSockets` guardrails. |
| **ZM-T5-3B** | `nativeProcThreads=40, voluntaryCtxtDelta=81, nonvoluntaryCtxtDelta=5` *(earlier Run 1 session log: `nativeProcThreads=39, voluntaryCtxtDelta=80, nonvoluntaryCtxtDelta=12`)* | **Coarse** | Zero-Mazewall sees only process-wide `/proc/self/task` counts and aggregate context switches — no per-worker `futex` wait counts (`perWorker={...}`) or off-CPU attribution (`wallMs`/`cpuMs`/`offCpuMs`) *(5 un-warmed ONNX-only iterations, no tokenizer)*. |

---

## 6. Follow-Up Status & Harness Artifacts

No new hot-backlog issues were filed from Tier 5 because both Mazewall defects discovered during the hunt are already implemented and verified on local branches (awaiting push/merge once GitHub CLI auth is restored):

1. **PR 1 (`fix/testing-negative-sockfd-probe`, `d5ddfc70`):** Negative 32-bit `sockfd` `-EBADF` capability-probe filtering in `:testing` `IoBoundary`.
2. **PR 2 (`fix/sbob-xray-streaming-large-jars`, `32179434` + `d3f1ce80`):** Streaming disk archive scanning, bounded `HierarchyIndex`/RTA caches, O(1) header lookups, and lazy URL slice context in `:sbob:core` (passes `124/124` Spring AI `2.1.1` runtime JARs at `-Xmx512m`).

Minor observations retained as research notes only (no backlog issue filed):
- `FORBID_NATIVE_LIBRARY_LOAD` prints `fdMetadata?.path = null` while populating `detail` (`T5-3A-fresh`).
- `openai-java-core-4.101.0.jar` (`36,694` classes) finishes with `completeness=PARTIAL_UNVERIFIED` at `449.2–475.5 MB` of `-Xmx512m`.
- `spring-ai-transformers-2.1.1.jar` ships a `133`-byte Git LFS pointer for `onnx/all-MiniLM-L6-v2/model.onnx`.

Harness artifacts created (all gitignored under `build/scratch/oss-hunt/harness/`):
- `settings.gradle.kts`, `build.gradle.kts`, `build/spring-ai-runtime-jars.txt` (124 JARs)
- `src/springAiTest/kotlin/oss/hunt/springai/`: `SpringAiMcpHuntTest.kt`, `SpringAiStreamingHuntTest.kt`, `SpringAiTransformersHuntTest.kt`, `SpringAiNativeLoadHuntTest.kt`, `SpringAiXrayHuntTest.kt`, `SpringAiZeroMazewallReproTest.kt`
