# SBoB Dependency X-Ray Showcase

These real, reproducible capability nutrition labels were generated directly from Maven Central artifacts and the local `sbob-cli` bundle using [`scripts/generate-xray-showcase.sh`](../../scripts/generate-xray-showcase.sh).

> **Static Analysis Guarantee Note:** Offline bytecode X-Rays cannot guarantee the absence of dynamic, reflective, native (`.so`/`.dylib`/`.dll`), or non-JVM behavior. Treat these tables as static triage nutrition labels — enforce hard OS boundaries at the Linux kernel with Mazewall (`ProcessLockdown` / `MazewallProcess` / Portals).

## Real-World Library Comparisons

| Category | Candidates | Interactive HTML | Markdown Summary | Key Static Highlights |
| --- | --- | --- | --- | --- |
| JSON Parsers | `com.fasterxml.jackson.core:jackson-databind:2.18.2` vs `com.google.code.gson:gson:2.11.0` | [json-parsers-compare.html](json-parsers-compare.html) | [json-parsers-compare.md](json-parsers-compare.md) | Jackson: `4` effects (`FS_READ`, `FS_WRITE_MUTATE`, `NET_CONNECT_TCP`, `NET_DATAGRAM` in `<clinit>`), `1` risk flag (`CLINIT_OS_SINK`), `4` sysprops, `4` gaps. Gson: `1` effect (`NET_DATAGRAM`), `0` `<clinit>`, `0` risk flags, `2` sysprops, `2` gaps. |
| HTTP Clients | `com.squareup.okhttp3:okhttp:4.12.0` vs `org.apache.httpcomponents.client5:httpclient5:5.4.1` | [http-clients-compare.html](http-clients-compare.html) | [http-clients-compare.md](http-clients-compare.md) | OkHttp: `4` effects (`FS_READ`, `FS_WRITE_MUTATE`, `NET_CONNECT_TCP`, `NET_DATAGRAM`), `0` `<clinit>`, `0` risk flags, `4` sysprops, `7` gaps. HttpClient 5: `6` effects (adds `NET_ACCEPT`, `NET_BIND_LISTEN`), `0` `<clinit>`, `0` risk flags, `4` sysprops, `8` gaps. |
| Logging | `ch.qos.logback:logback-classic:1.5.12` vs `org.apache.logging.log4j:log4j-core:2.24.3` | [logging-compare.html](logging-compare.html) | [logging-compare.md](logging-compare.md) | Logback: `6` effects (incl. `NET_ACCEPT`, `NET_BIND_LISTEN`), `0` `<clinit>`, `1` risk flag (`ENV_AND_NET_EXFIL_PAIR`), `dyn` env read, `9` sysprops, `9` gaps. Log4j Core: `5` effects (incl. `JVM_ATTACH_JMX` in `<clinit>`), `4` `<clinit>` effects, `3` risk flags (`BUILD_OR_AGENT_OS_HOOK`, `CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR`), `1+<System.getenv()>(+dyn)` env reads, `12` sysprops, `7` gaps. |

## Self-Scan (`sbob-cli`)

| Subject | Interactive HTML | Markdown Summary | Key Static Highlights |
| --- | --- | --- | --- |
| `sbob-cli-0.1.0-SNAPSHOT-all.jar` (`--entry-class dev.mazewall.sbob.cli.SbobCli --app-package dev.mazewall.sbob`) | [sbob-cli-self-xray.html](sbob-cli-self-xray.html) | [sbob-cli-self-xray.md](sbob-cli-self-xray.md) | `COMPLETE_WITH_STATIC_LIMITATIONS` (`1` analyzed, `0` unanalyzed); surfaces `SHADED_OR_UNIDENTIFIED_ARTIFACT` (`org.jetbrains:annotations`, `org.snakeyaml:snakeyaml-engine`), `NATIVE_CODE_OPAQUE` (bundled `zstd-jni`), `PROCESS_EXEC` (`NativeBinarySealer#runObjcopy`), `NET_CONNECT_TCP` (`MavenGavResolver`), and `ENV_AND_NET_EXFIL_PAIR` (`CI`, `GITHUB_ACTIONS`, `SOURCE_DATE_EPOCH`). |

## Reproduce Locally

```bash
./scripts/generate-xray-showcase.sh
```

Set `MAVEN_REPO` or `M2_CACHE_DIR` to point at an internal mirror or isolated cache directory, or `SHOWCASE_OUT_DIR` to write outputs elsewhere. See the [SBoB Dependency X-Ray guide](../guides/sbob-xray.md) for CLI flags, policy snippets, pre-build manifest scanning, and CI gating.
