# SBoB X-Ray Comparison

> **Static Comparison Note:** Offline bytecode analysis cannot guarantee absence of dynamic, reflective, native, or non-JVM behavior.

## Candidates (2)

| Candidate | Completeness | Readiness | Effects | `<clinit>` | Risk Flags | Native Libs | Env Reads | SysProps | Gaps |
|---|---|---|---|---|---|---|---|---|---|
| `com.fasterxml.jackson.core:jackson-databind:2.18.2` | `COMPLETE_WITH_STATIC_LIMITATIONS` | `LIBRARY_ONLY_BLOCKED` (3) | `4` | `1` | `1` | `0` | 0 | `4` | `4` |
| `com.google.code.gson:gson:2.11.0` | `COMPLETE_WITH_STATIC_LIMITATIONS` | `LIBRARY_ONLY_BLOCKED` (3) | `1` | `0` | `0` | `0` | 0 | `2` | `2` |

## Capability Matrix

| Capability | Kind | `com.fasterxml.jackson.core:jackson-databind:2.18.2` | `com.google.code.gson:gson:2.11.0` | Unique To |
|---|---|---|---|---|
| `JVM_EFFECT_FS_READ` | `EFFECT` | `YES` | `NO` | `com.fasterxml.jackson.core:jackson-databind:2.18.2` |
| `JVM_EFFECT_FS_WRITE_MUTATE` | `EFFECT` | `YES` | `NO` | `com.fasterxml.jackson.core:jackson-databind:2.18.2` |
| `JVM_EFFECT_NET_CONNECT_TCP` | `EFFECT` | `YES` | `NO` | `com.fasterxml.jackson.core:jackson-databind:2.18.2` |
| `JVM_EFFECT_NET_DATAGRAM` | `EFFECT` | `CLINIT` | `YES` | — |
| `CLINIT_OS_SINK` | `RISK_FLAG` | `YES` | `NO` | `com.fasterxml.jackson.core:jackson-databind:2.18.2` |
