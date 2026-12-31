---
status: active
owner_packages: ["dev.mazewall.enforcer.api", "dev.mazewall.profiler.api", "dev.mazewall.sbob.schema", "dev.mazewall.sbob.runtime"]
last_verified: 2026-12-24
---

# SBOB spec interop

Status: Implemented across PR 4A-1 (Landlock `EXECUTE` + ABI 4 TCP port policy), PR 4A-2 (`:sbob:schema` JPMS reuse + `SbobProjector`/`SbobParser`, subsequently moved from `:enforcer` to `:sbob:runtime` to keep `:enforcer` free of `:sbob:schema`/`snakeyaml-engine`), PR 4B (`:profiler` rootless `USER_NOTIF` `argv`/`/proc/<tid>/exe`/protocol capture + `BillOfBehavior.toRuntimeProfile` / `RuntimeProfileExporter`), and PR 4C (retired legacy private `sbob.schema.json`, `BobDeserializer`, `PolicyTransformer`, `BillOfBehaviorDto`, `SbobParser.parseJsonToPolicy`, and `BillOfBehavior.toJson`/`fromJson`/`fromFile`/`fromStream`).
Spec pin: [sbob-spec 0.4.0](https://github.com/k8sstormcenter/sbob-spec/blob/main/spec/sbob-v0.4.0.md) (`apiVersion: profiles.sbob/v1beta1`, `kind: RuntimeProfile`). The website summary still says 0.3.2; that summary is not the pin.
Date: 2026-12-16.

This design covers both directions: the profiler emits a document a 0.4.0 consumer can read, and `:sbob:runtime` (`dev.mazewall.sbob.runtime.SbobParser`) projects a 0.4.0 document onto `:enforcer` policies using only public APIs. Mazewall supports only the standard SBOB v0.4.0 `RuntimeProfile` YAML/JSON format (`SbobParser.parseToPolicy` / `parseRuntimeProfile` / `project` / `projectYaml`, and `BillOfBehavior` / `ProfilingResult` / `ProfileDocument.toRuntimeProfile` / `toRuntimeProfileYaml`); legacy private JSON (`sbob.schema.json`, `BobDeserializer`, `PolicyTransformer`, `SbobParser.parseJsonToPolicy`) has been removed pre-1.0. Note also that `ProfileDocument.toJson()` (`formatVersion`, `behavior`, `coverage`) is Mazewall's profiler envelope JSON and remains distinct from SBOB manifests. The concept of record, including the static fat-JAR generator, is [proposal-sbob-concept.md](proposal-sbob-concept.md).

## Decision

Enforcement is best-effort. `project` always returns a policy plus a fidelity report. It does not refuse a document because a field cannot be expressed in seccomp or Landlock. The report is part of the return value, not a log line.

That choice widens argument lists, DNS names, addresses, and path patterns by default. It is an explicit product choice for this interop, not a silent fallback. - Three cases still throw, because they are not gaps:

- the text is not a valid `RuntimeProfile` in `profiles.sbob` (including legacy private JSON)
- a grouped document is projected without a container name
- the selected `subject` label disagrees with the `subject` field

Install still fails closed when the projected policy asks for a Landlock feature the running kernel does not have. That is the existing ABI check, not a new refusal of the document.

## What exists

The in-repo "SBoB" is a private object: `opens`, `fsWritePaths`, `syscalls`, `execs`, `connects`. `enforcer/src/main/resources/sbob.schema.json` describes that object. `SbobParser.parseJsonToPolicy` maps syscall names and pruned paths onto a caller-supplied base and drops unknown syscall names. `BillOfBehavior.toPolicy()` refuses observed exec and connect destinations because they cannot be enforced.

None of that is a `RuntimeProfile`. A generated file would not pass a 0.4.0 consumer.

Observed gaps that the export must not paper over:

- `TraceEvent.Exec` stores a path and no argv. An exec entry without `args` admits only an empty argument vector (2.3.2). Emitting `{path}` for a real `execve` is a false document.
- Opens are path strings. The spec entry is `{path, flags, processes}`.
- Connects are `host` plus optional `port`. The spec entry is an `egress` neighbor with `dnsNames` or `ipAddresses` and a port key.
- Landlock in this tree has no TCP port rules. `getNetAccessMask` only sets a global connect/bind mask when those syscalls are denied.

## Conformance we claim

| Class | Claim |
|---|---|
| Document producer (chapter 1) | Yes, for documents this export writes. Chapter 3 collapse is not claimed. |
| Matcher (chapter 2) | No. Projection classifies tokens; it does not admit observations. |
| Composer, verifier, rule engine (chapters 4–6) | No. |
| Second engine (chapter 7) | The projection is the engine's own data. It does not translate CEL, and it does not emit rules. |

A learned document must not carry `sbob/managed-by: User` (1.2.3, 1.2.4). The export never writes that annotation. The enforcer still projects learned documents, and the report says the spec does not let a learned document govern.

## Non-goals

- Reference collapse, fragment composition, signatures, CEL, and wire-intent evaluation.
- Applying `spec.seccompProfile`. The spec carries it and does not evaluate it.
- Replacing `ProfileDocument` (`formatVersion`, `behavior`, `coverage`). (Legacy `sbob.schema.json`, `BobDeserializer`, `PolicyTransformer`, `SbobParser.parseJsonToPolicy`, and `BillOfBehavior.toJson`/`fromJson`/`fromFile`/`fromStream` were retired in PR 4C.)
- A new Gradle module. `:profiler` already depends on `:enforcer`.
- HTTP, TLS, headers, capabilities, and argv as kernel policy. They stay in the report.

## Document model

Reuses [`:sbob:schema`](../../sbob/schema/src/main/kotlin/dev/mazewall/sbob/schema/RuntimeProfileDocument.kt) (`dev.mazewall.sbob.schema.RuntimeProfileDocument` and `RuntimeProfileCodec`), exposed via compiled JPMS (`module dev.mazewall.sbob.schema`, `requires transitive` from `dev.mazewall.enforcer`) rather than duplicating a second model or YAML parser in `:enforcer`. YAML uses `snakeyaml-engine` (`3.2`) with duplicate keys, recursive keys, and alias expansion disabled; JSON stays on `kotlinx.serialization`. Unknown fields and the difference between absent, empty, and null round-trip unchanged (1.9).

`SbobParser.parseToPolicy` parses standard SBOB v0.4.0 `RuntimeProfile` YAML/JSON documents (`kind: RuntimeProfile` and `apiVersion` starting with `profiles.sbob/`) via `parseRuntimeProfile` and projects them through `SbobProjector`. Legacy private JSON objects without `kind`/`apiVersion` are rejected with `IllegalArgumentException`.

## Generation

`BillOfBehavior.toRuntimeProfile(name, subject, coverage)` builds a learned document. `name` is required and non-empty. `subject` defaults to `host`.

Envelope:

- label `sbob/subject-type` equals `subject` (1.8)
- annotation `sbob/spec-version: "0.4.0"`
- annotation `sbob/status`: `completed` when coverage is complete, otherwise `incomplete`
- annotation `sbob/completion`: `complete` or `partial`
- no `sbob/managed-by`

An optional workload identity computes the 1.12 instance slug and uses that as `metadata.name`. Without it, the caller-supplied name is written as given, and the export does not claim 1.10.2 or 1.12.

Sections are omitted when empty (1.3.1). The export writes only what it observed:

| Observation | Field | Rule |
|---|---|---|
| syscalls | `spec.syscalls` | Linux names, byte-for-byte. The enum name lowercased is the name, plus an override map for any enum whose Linux name differs. No star. |
| opens | `spec.opens` | One entry per literal path. `flags` are the decoded `O_*` symbols; an unknown bit is omitted and completion becomes `partial`. `processes` is set only when the opener executable for that event is known. Do not stamp the JVM binary onto another process's open. |
| exec | `spec.execs` | `path` plus the argv the tracer read. The first element is the pathname the call received (2.3.11). |
| connect | `spec.egress` | An IP literal goes to `ipAddresses`; anything else that is a DNS name goes to `dnsNames`. `identifier` is a stable key derived from the peer and must not be `host-entity`, `host-entity-resolved`, or `host-entity-claimed`. A known TCP port is `{name: TCP-<port>, protocol: TCP, port}`. Protocol is omitted when the event does not know it. `type: external` is written; this version has no default. |

Exec argv is a profiler change, not a serializer change. `TraceEvent.Exec` and `createExecEvent` must materialize the argv with the same process-memory read used for paths. If that read fails, the entry is `{path, args: [⋯⋯]}`. The run-token matches zero or more arguments (2.3.5), so the entry still admits the execution. Completion is `partial`. Do not emit a path-only exec entry.

No capabilities, endpoints, ingress, subtract, `seccompProfile`, or call stacks. Stacks stay on `ProfileDocument`.

Syscall names are compared byte-for-byte (2.8.1). `OPENAT` is not a valid name; `openat` is.

## Enforcement

```text
project(document, base, runtime, container?) -> SbobProjection
```

`SbobProjection` holds the `Policy` and the report. The policy is the caller-supplied `base` plus the grants and denials below. Absent sections do not become deny-all. An absent `syscalls` list must not kill the JVM. The report records each absent section as `not enforced`.

`runtime` selects the JVM floor (`JvmFloorPresets.fullJvmFloor()` for the selected `RuntimeProfile`). The floor is always unioned into the syscall allow set. A subtract of a floor syscall is ignored. Both facts are report entries. This keeps the existing coordination invariant; it is not an SBOB match result.

Grouped documents use only the named container section (1.5.3). Top-level behaviour sections of a grouped document are not projected.

### What is applied

- **Syscall names.** Known names are allowed on the base. A subtract of a known non-floor name removes it. The star admits every known name and is reported as unrestricted. An unknown name is reported and not dropped quietly.
- **Literal opens.** `O_RDONLY` grants Landlock read. `O_WRONLY`, `O_RDWR`, and `O_CREAT` grant write. Other flags (`O_CLOEXEC` and the like) do not change the grant. A literal subtract path is not granted. Relative literals are resolved against the caller's base directory, as the legacy parser does today.
- **Literal exec paths.** Landlock `EXECUTE` on that path, and `execve` / `execveat` allowed. A subtract entry that denies the path regardless of arguments (2.9.4) removes the grant. Argument subtracts are not applied.
- **TCP ports.** A numeric TCP port in `egress` becomes an allowed connect port. The same for `ingress` and bind. Port `0` is port 0, not a wildcard (2.7.4). This needs two new policy fields, `allowedTcpConnectPorts` and `allowedTcpBindPorts`, and `LANDLOCK_RULE_NET_PORT` rules when the set is non-empty and the ABI is at least 4. An empty set must not set the net handled-access mask, or every TCP connect is denied. ABI below 4 fails at install, with the report already saying ABI 4 is required.

### What is reported and not treated as a precise grant

These widen, which is the chosen default:

- `args`, `argsRegex`, and `processes`
- DNS names, IP addresses, CIDR blocks, selectors, UDP, and SCTP
- capabilities, endpoints, headers, TLS extensions, `rulePolicies`
- a carried `seccompProfile`
- a path pattern Landlock cannot express as that pattern

Path patterns use chapter 2, not a private wildcard:

- `⋯` (U+22EF) is the one-token. `...` and `…` are literal.
- In a path, a segment that is exactly `⋯` matches one segment. A segment that is exactly `*` matches as in 2.2.5 and 2.2.6. A run-token inside a path is literal, and a pattern such as `/tmp/⋯⋯` matches nothing (2.2.10, 2.10). Do not turn a dead pattern into a directory grant.
- A trailing `*` segment (`/etc/*`) is applied as a grant on the literal parent. The report says the directory inode itself is included, which the pattern does not match.
- A one-token segment (`/etc/⋯`) is applied as a grant on the literal parent. The report says nested paths under that parent are included, which the one-token does not match.
- `*` and `/*`, and any pattern whose literal prefix is empty or `/`, grant `/` only when the base does not already allow that access. The report says the filesystem is unrestricted by that entry.

A subtract that would need a hole inside a granted directory cannot be expressed. The parent grant stays, and the subtract is a report entry. Dropping the parent would deny paths the document admits.

## Public surface

- Parse and write `RuntimeProfileDocument` (`parseRuntimeProfile`, `toYaml`, `toJson`)
- `parseToPolicy(path | stream | content, base, baseCwd)`
- `project(document, base, runtime, container?, baseCwd?)` and `projectYaml(...)`
- `BillOfBehavior` / `ProfilingResult` / `ProfileDocument.toRuntimeProfile(name, subject, coverage)` and `toRuntimeProfileYaml(...)`

No install method. Existing install paths take the projected policy. Landlock still runs before seccomp.

## Tests

Host tests, no new container suite:

- a shop-shaped YAML document round-trips, including an unknown field
- the export has the envelope above and never has `sbob/managed-by: User`
- a path-only exec is not emitted; a failed argv read emits `args: [⋯⋯]` and `partial`
- syscall names are lowercase Linux names
- legacy private `BillOfBehavior` JSON (`{}`, `{"opens":[...]}`, etc.) is rejected by `parseToPolicy`, `parseRuntimeProfile`, and `projectYaml`
- projection: literal open granted; trailing `*` widened and reported; `/tmp/⋯⋯` not granted; floor syscall kept despite subtract; unknown syscall reported; grouped document without a container name throws
- an empty TCP port set does not set the net handled-access mask

One existing kernel test class covers a granted TCP port and a denied one, on ABI 4 or newer.

## Risks

- 0.4.0 is a draft. The pin is the chapter text on `main` at the time of implementation, not the website summary.
- Prefix grants over-approve. `/etc/⋯` applied as `/etc` allows `/etc/ssh/sshd_config`, which the pattern does not match.
- Best-effort ignores argument and DNS subtracts. A document that allows `curl` and subtracts `--insecure` still allows `curl` with `--insecure` after projection.
- A learned document that this enforcer installs is not a governing document under 1.2.4. The report says that; the install does not.
