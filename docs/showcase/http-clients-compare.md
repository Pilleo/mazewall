# SBoB X-Ray Comparison

> **Static Comparison Note:** Offline bytecode analysis cannot guarantee absence of dynamic, reflective, native, or non-JVM behavior.

## Candidates (2)

| Candidate | Completeness | Readiness | Effects | `<clinit>` | Risk Flags | Native Libs | Env Reads | SysProps | Gaps |
|---|---|---|---|---|---|---|---|---|---|
| `com.squareup.okhttp3:okhttp:4.12.0` | `COMPLETE_WITH_STATIC_LIMITATIONS` | `LIBRARY_ONLY_BLOCKED` (3) | `4` | `0` | `0` | `0` | 0 | `4` | `7` |
| `org.apache.httpcomponents.client5:httpclient5:5.4.1` | `COMPLETE_WITH_STATIC_LIMITATIONS` | `LIBRARY_ONLY_BLOCKED` (3) | `6` | `0` | `0` | `0` | 0 | `4` | `8` |

## Capability Matrix

| Capability | Kind | `com.squareup.okhttp3:okhttp:4.12.0` | `org.apache.httpcomponents.client5:httpclient5:5.4.1` | Unique To |
|---|---|---|---|---|
| `JVM_EFFECT_FS_READ` | `EFFECT` | `YES` | `YES` | — |
| `JVM_EFFECT_FS_WRITE_MUTATE` | `EFFECT` | `YES` | `YES` | — |
| `JVM_EFFECT_NET_ACCEPT` | `EFFECT` | `NO` | `YES` | `org.apache.httpcomponents.client5:httpclient5:5.4.1` |
| `JVM_EFFECT_NET_BIND_LISTEN` | `EFFECT` | `NO` | `YES` | `org.apache.httpcomponents.client5:httpclient5:5.4.1` |
| `JVM_EFFECT_NET_CONNECT_TCP` | `EFFECT` | `YES` | `YES` | — |
| `JVM_EFFECT_NET_DATAGRAM` | `EFFECT` | `YES` | `YES` | — |
