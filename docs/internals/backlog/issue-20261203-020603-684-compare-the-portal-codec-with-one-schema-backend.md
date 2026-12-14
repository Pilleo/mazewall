---
title: "Compare the portal codec with one schema backend"
severity: "LOW"
status: "deferred"
priority: medium
dependencies:
  - "issue-20261203-020602-122-inspect-micronaut-reuse-before-a-portal-codec-chan"
component: "docs"
target_modules: []
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalCodec.kt"
  - "docs/internals/designs/portal/local-service-isolation-design.md"
target_symbols:
  - "PortalCodec"
open_questions: true
---

# 🟡 [Severity: LOW]: Compare the portal codec with one schema backend

**Context:**

Determine whether one schema-driven JVM decoder is worth prototyping for Portals
M2. Revision 4 keeps `PortalCodec` as the baseline and names standard Protobuf
as the reference for comparison. Pin the runtime and generation tool versions,
the schema, and the MazeWall revision used for the comparison. Keep Fory and Kryo
in reserve.

The receiver chooses the schema, limits, and reconstruction path from its local
contract. The worker controls the reply bytes. A well-formed reply still needs
independent host authorization for any value that affects a business or security
decision. Apply the same receiver rules to both paths. [Receiver trust contract](resolved/issue-20261203-020601-841-record-the-portal-receiver-side-threat-contract.md)

**Needed:**

Use the existing standalone reconstruction harness and its qualified finite DTO
as the starting point. Use a disposable JVM fixture for any candidate probes.
Compare the values the host application receives and the work the host performs
from the start of decoding through reconstruction. Keep production dependencies,
wire format, Unix-socket transport, and file-descriptor validation unchanged.
HTTP interception and framework adapters stay deferred. [Reconstruction harness](resolved/issue-20261203-020603-081-add-a-standalone-portal-reconstruction-harness.md)

## Comparison cases

| Area | Evidence to record |
|---|---|
| Value fidelity | Start with the same supported values on both paths. Compare null, absent, and explicit default values, nested collections, and decimal precision. Record the observable value or rejection for each case. |
| Schema rules | Compare how each path handles mismatched schemas, unexpected subtypes, unknown fields, and duplicate fields. State which cases the documented configuration supports and which need to be excluded from a Portal contract. |
| Decode budgets | Exercise inputs near and beyond limits for bytes, nesting, and aggregate collection or field work. Record when each limit takes effect relative to allocation and reconstruction, including where enforcement would need a Portal-owned check. |
| Invalid replies | Exercise truncated data, trailing bytes, and invalid lengths. Record the error and which host operations had already run. Keep these cases separate from the honest-value comparison. |
| Host construction | List constructors, setters, custom decoders, and equality or hashing calls reachable from a reply. Record whether each runs before or after validation, how it is selected, and whether supported backend settings can exclude an unqualified path. |
| Maintenance | Identify runtime and tool dependencies, generated code, and MazeWall-owned checks. Record who maintains each piece and what a version upgrade would require us to requalify. |

Use documented backend mechanisms. If a required property depends on a fork,
an undocumented hook, or application callbacks that the host contract cannot
qualify, record that gap. Keep broader constructor equivalence, including
non-idempotent normalization, under [#457](issue-20261203-071022-457-qualify-portal-dto-constructor-equivalence.md).

**Acceptance:**

- Write a comparison note with the exact versions and schema, reproducible JDK
  25 commands, and links to primary sources for backend behavior. Label each
  result as observed in the fixture, documented, or still unverified.
- Record a verdict for each required receiver guarantee and name the owner of
  every required check. Keep semantic equivalence, malformed-input handling,
  and host callback timing visible as separate results.
- Recommend retaining the current codec, prototyping the candidate in a
  follow-up, or rejecting the candidate. Name the evidence that determines the
  recommendation and the minimum scope of any follow-up.

**Findings (2026-12-03):**

The [Protobuf comparison](../reviews/2026-12-03-portal-codec-schema-comparison.md) stands. `protobuf-java` 4.36.2 is not a Portal decoder: `parseFrom` retains unknown fields and keeps the last duplicate singular value. That result does not decide that a custom codec is safer or cheaper than every maintained backend.

- A worker that stays inside its kernel and cgroup limits can be accepted as the source of the library's answer. A wrong age is that answer, not a codec defect.
- Writing the reply is allowed. A clean worker trace does not inspect those bytes. Size and depth limits still belong on the host.
- The same bytes, the same library version, and one pinned configuration produce the same fields for a record that only stores its arguments. Calling that constructor on the host is not a special hazard. The application's existing mapper, with different modules or type tags, is a different function.
- A worker trial decode does not prove which bytes or configuration the host will run. Do not add one. Do not add a construction tracer. Object construction is not a syscall, and the trace would watch the worker rather than the host call.
- CBOR is a reasonable maintained framing to compare. It is not a proof that the host decode matches the worker decode.
- Simple field data can round-trip. A class whose constructor has side effects cannot be promised a transparent round trip. The latter is out of scope.

`PortalCodec` remains the current baseline. This issue stays open for one later comparison, not a production dependency change.

**Remaining:**

**Compare partial reuse.** Keep MazeWall's generated field mapping and
host-selected construction for one unmodified Java DTO. In a disposable
fixture, try a maintained backend, such as kotlinx.serialization CBOR, only
for encoding and decoding the field values sent over IPC. The worker's
application parser interprets the original input once. If it resolves an
omitted age to `0`, the reply carries `0`; the host need not reproduce the
parser's defaulting rules. The backend need not generate a serializer for the
Java DTO.

Compare this path with `PortalCodec`: verify that the caller receives the same
DTO type and field values and that the host validates the complete reply
within its limits before constructing application objects. Identify which
MazeWall-owned codec code can be deleted, counting any new adapters and checks
against those savings. No worker trial decode or construction tracer.

## Deferral Reason & Unblock Path

**Reason:** Portal post-M1 hardening, batching/codec performance, and framework pilot items (note: `619` is partially superseded for root-launcher deployments by resolved `#197`, and `457` already tests current `PortalCodec` equivalence while waiting on `#684`) are deferred to Track 3–4 while Track 0–2 prioritizes `:enforcer`, `MazewallProcess`, Spring AI, and `:profiler` stability.

**Unblock Path:** Resume in Track 3–4 after Track 0–2 ships, following dependency order (`#291` -> `#201` -> `#452`, `#684` -> `#457`, `#388` -> `#106`, and delegated cgroup v2 host setup for `#932`/`#158`).
