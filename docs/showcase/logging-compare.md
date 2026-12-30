# SBoB X-Ray Comparison

> **Static Comparison Note:** Offline bytecode analysis cannot guarantee absence of dynamic, reflective, native, or non-JVM behavior.

## Candidates (2)

| Candidate | Completeness | Readiness | Effects | `<clinit>` | Risk Flags | Native Libs | Env Reads | SysProps | Gaps |
|---|---|---|---|---|---|---|---|---|---|
| `ch.qos.logback:logback-classic:1.5.12` | `COMPLETE_WITH_STATIC_LIMITATIONS` | `LIBRARY_ONLY_BLOCKED` (3) | `6` | `0` | `1` | `0` | dyn | `9` | `9` |
| `org.apache.logging.log4j:log4j-core:2.24.3` | `COMPLETE_WITH_STATIC_LIMITATIONS` | `LIBRARY_ONLY_BLOCKED` (3) | `5` | `4` | `3` | `0` | 1+&lt;System.getenv\(\)&gt;\(+dyn\) | `12` | `7` |

## Capability Matrix

| Capability | Kind | `ch.qos.logback:logback-classic:1.5.12` | `org.apache.logging.log4j:log4j-core:2.24.3` | Unique To |
|---|---|---|---|---|
| `JVM_EFFECT_FS_READ` | `EFFECT` | `YES` | `YES` | — |
| `JVM_EFFECT_FS_WRITE_MUTATE` | `EFFECT` | `YES` | `CLINIT` | — |
| `JVM_EFFECT_JVM_ATTACH_JMX` | `EFFECT` | `NO` | `CLINIT` | `org.apache.logging.log4j:log4j-core:2.24.3` |
| `JVM_EFFECT_NET_ACCEPT` | `EFFECT` | `YES` | `NO` | `ch.qos.logback:logback-classic:1.5.12` |
| `JVM_EFFECT_NET_BIND_LISTEN` | `EFFECT` | `YES` | `NO` | `ch.qos.logback:logback-classic:1.5.12` |
| `JVM_EFFECT_NET_CONNECT_TCP` | `EFFECT` | `YES` | `CLINIT` | — |
| `JVM_EFFECT_NET_DATAGRAM` | `EFFECT` | `YES` | `CLINIT` | — |
| `BUILD_OR_AGENT_OS_HOOK` | `RISK_FLAG` | `NO` | `YES` | `org.apache.logging.log4j:log4j-core:2.24.3` |
| `CLINIT_OS_SINK` | `RISK_FLAG` | `NO` | `YES` | `org.apache.logging.log4j:log4j-core:2.24.3` |
| `ENV_AND_NET_EXFIL_PAIR` | `RISK_FLAG` | `YES` | `YES` | — |
