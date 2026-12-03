# Local Service-Isolation Portals

## Scope

The first release is framework-agnostic local service isolation. It keeps an
existing Java or Kotlin service interface on the host and executes its
implementation in a restricted local child JVM. It is not a microservices
framework, a remote-execution protocol, or a dependency-injection framework.

This document defines the framework-agnostic Portal runtime. Optional framework
adapters consume its owned execution contract without adding Spring/Koog
dependencies to `:portals:runtime` or altering the boundary defined here.

The generated boundary currently supports copied primitive values, strings,
byte arrays (`byte[]`/`ByteArray`), `UUID`, `Instant`, `BigDecimal`, enums by
constant name, copied `List`/`MutableList` and `Map`/`MutableMap` contracts
(including inherited generic contracts and supported nested collections), and
validated records/constructor-backed value objects composed from those types.
Codegen publication validates that all configured destination and staging
directories (after canonicalizing symlinks and relative segments) are pairwise
disjoint before creating, moving, or deleting output trees.
It rejects streams unless an explicit snapshot adapter is configured. An
inbound `InputStream` opts in only with
`@PortalInputSnapshotAdapter(maximumBytes = ...)`: the generated host adapter
copies at most that many bytes without closing the caller-owned stream, while
the worker receives a fresh finite stream. It never carries mutable identity or
Java serialization across the process edge.

## Service manifest

Each generated service contributes one immutable manifest. The manifest is
data, not a launch command: it names the service contract, worker-only
implementation and dispatcher, value-schema identity, isolation group,
instance mode, policy profile, and worker artifact. Launch-specific classpath
materialization belongs to the runtime and is deliberately not encoded into a
service definition.

The wire fingerprint includes explicit schema and codec versions. The generator
hashes methods in signature order and preserves payload order within each
method, including record components and nested generic shapes. Enum constant
names and their declaration order enter the fingerprint. Declared exception
binary names are sorted before hashing. Declaration reordering does not change
the fingerprint, while adding, removing, or renaming an exception does. The
fingerprint describes the generated wire contract. The bundle digest separately
identifies the executable contents.

Regenerate the host and worker together when a schema changes. The worker
compares its packaged manifests against the launch generation before
constructing guest services or publishing readiness.

### Receiver-owned decode shapes

The resolved method has two directional shapes. The worker's `Request` shape
fixes parameter order, capability slots, and the fields to read. The host's
`Response` shape fixes the result and permits no capability slots. Failure
frames use the existing bounded remote-error envelope. `portalDescribe`
reports the receiver and message kind beside the corresponding shape. Both
generated callers and dispatchers use the same resolved shapes and existing
schema fingerprint.

A nullable top-level slot has an explicit boolean presence value. Each required
slot is positional. Enum slots resolve names only within the enum declared by
the local contract. The reader applies its existing frame, value and collection
limits. The broker supplies the active reply budget from local configuration.
Both receivers require complete consumption before invoking generated DTO
construction. This also applies when two request arguments share the same DTO
class. The receive operation selects constructors at generation from the
resolved shape. Application constructor behavior and parser property ownership
still require the separate qualification described in the
[receiver trust contract](../portal-design.md#receiver-side-trust-contract).

## Worker bundles

The host supplies each named worker artifact as a `PortalWorkerArtifact`: a
bundle path paired with its SHA-256 digest. Before a broker starts, the runtime
verifies that digest, extracts the ZIP into a digest-addressed cache directory,
and builds the child JVM classpath only from sorted JARs under the extracted
`lib/` directory. It never substitutes the broker's own classpath.

The runtime derives the cache identity from both the verified bundle digest and
the manifest schema ID. A changed contract schema therefore receives a fresh
materialization even when it refers to the same bundle artifact.
The cache root and every published cache entry must be real directories, never
symbolic links; an application-controlled redirect is a startup failure.

## Resource profiles

`policyProfile` is resolved by the host's `PortalRuntimeConfig.workerProfiles`
registry before any worker is spawned. A profile may declare an explicit JVM
heap maximum, a cgroup v2 memory maximum, a cgroup v2 CPU quota/period, and a
cgroup v2 task maximum (`maxTasks`). The task limit counts Linux tasks,
including JVM platform threads. A memory-limited profile must reserve at least
32 MiB above its heap maximum for JVM non-heap memory.

The profile can also declare per-device block I/O rates and a process open-file ceiling
through `PortalWorkerResourceLimits`. Block-I/O rates apply to the supplied Linux
major/minor devices. The kernel throttles accounted operations and permits temporary
bursts. Mount and filesystem configuration controls writeback attribution. Socket
traffic is governed by the IPC and network policies.

Every manifest profile must resolve. A profile with CPU, memory, task, or block I/O limits also
requires an application-supplied delegated cgroup v2 root. Portal validates the
requested controllers, creates a runtime-owned child cgroup, writes limits,
and attaches the worker PID before it can publish READY or construct guest
services. Broker launches carry a required session/PID parent authorization frame;
the child waits for it before containment and guest initialization. The parent sends
it only after cgroup setup succeeds. Linux allows migration into a cgroup even if
the resulting task count exceeds `pids.max`, so the broker checks `pids.current`
immediately after attachment and rejects over-limit launches before authorization.
The deployment's parent cgroup governs JVM bootstrap before attachment.
Missing delegation, unsupported controllers, or cgroup write failure
are startup failures; Portal never falls back to an unbounded worker.

For an open-file ceiling, the trusted worker bootstrap lowers both soft and hard
`RLIMIT_NOFILE` without increasing either inherited limit. The broker and worker
check the applied ceilings, descriptor numbers and absence of permitted
`CAP_SYS_RESOURCE`. Both sides bind the observed ceilings to the same parent
authorization and readiness identity. The deployment supplies any limit needed
before the JVM reaches worker bootstrap.

For aggregate admission within one runtime, `PortalRuntime.open(config, budget)`
rejects a process or configured-memory budget violation before any broker is acquired.
`config.capacityPlan()` counts all configured groups, including lazy ones. Use
parent cgroup limits for budgets shared across runtimes and for bootstrap charges.

The parent session/PID acknowledgement is distinct from final readiness. The host captures
the verified artifact and actual ordered classpath-content generation, exact isolation-group
manifest generation and JVM runtime identity before launch. The child measures its own
classpath, artifact and defining-loader manifests and rejects a changed requested generation
before guest construction. It then installs and validates the actual required receipt
(new process-wide Seccomp and Landlock stages, fresh Landlock signal scope, no
fallback, exact static baseline policy), constructs the group dispatcher and sends
a strict bounded format-2 or format-3 socket ready record for the launch mode.
The host requires the exact session, child PID, protocol and measured generation plus
required protection, checked operator launch-contract and parent resource evidence under
the existing startup deadline. Stdout READY cannot
substitute for this record, even after a matching parent acknowledgement. The receipt
remains strongly rooted for the entire OS process lifetime, even if guest-created non-daemon
threads outlive main, initialization fails, or other shutdown hooks complete. The static
unsupervised baseline has no Java close/clear at hook completion. OS death reclaims native
resources; this does not claim Java receipt retirement or supervised-lease release.

Before launch, the host verifies the complete cached file set and each file's digest against
entries of the unchanged verified archive, then requires the exact archive JAR classpath.
Stable cache replacement, missing/extra files and symlinks fail; this association is not
deferred to C4 concurrent pinning. Generation measurement uses bounded work and the same
absolute startup/cancellation authority. Its physical blocking-I/O task remains owned if
interruption cannot end a filesystem operation; close remains retryable until it actually
ends. Deadline/cancellation returns do not launch a late child when that task later completes.
Cancellation callbacks are also physically owned asynchronous work: interrupting a channel
may wait on native I/O in its close callback. Close joins both the measurement and callback
threads under its budget and retains ownership while either remains alive.

Profiles do not vary the process sandbox in this release. Every worker retains
the existing fail-closed JVM filesystem allowlist, process-creation denial, and
network denial, and cross-process inspection denial. See the
[Portal launch and worker baseline](../enforcer/process-portal-design.md)
for the release boundary. Per-profile readable paths and arbitrary syscall
policies remain deferred.

## Diagnostics and failure evidence

Prepared operations additionally expose passive immutable execution diagnostics;
see [the shared observation contract](../core/execution-diagnostics.md). The
runtime keeps its existing public health model compatible. Diagnostic generation
comes from successful required readiness, never from profile configuration.

`PortalRuntime.health()` is read-only local diagnostics: for each group it
reports availability/state-loss, the worker PIDs still live in that runtime,
the resolved policy profile and configured resource contract, and the most
recent invocation's queue-admission and worker-execution
durations. These clocks are observations under the existing single absolute
deadline; they do not add a worker management endpoint or reset a call deadline
between phases.

For Gradle consumers that opt into a dedicated worker source set, the codegen
plugin supplies `portalWorkerBundle`. It packages the generated worker JAR and
the declared `portal-worker` bootstrap/runtime plus worker runtime JAR
dependencies as deterministic `lib/` entries. The
bundle is the deployment input. `publishPortalWorkerArtifactMetadata` embeds it as
opaque ZIP data under a digest-addressed classpath resource, with strict format-2
resource-name/digest metadata and an explicit artifact index. No build-machine path
is recorded. `PortalRuntimeConfig.load()` resolves exactly one bundle resource,
copies at most 64 MiB transactionally into a verified cache file, then uses the
existing bounded ZIP extractor. Missing/duplicate resources, unknown metadata,
digest mismatch and symlinked cache components reject before launch. The runtime
does not interpret format-1 local-path metadata; an application can still explicitly
supply a local `PortalWorkerArtifact` through configuration. An explicit registry
entry overlapping generated metadata must match the generated resolved artifact.
The bundle task also emits a sibling `.sha256` file.

Worker implementation/runtime configurations are independent of host implementation
and runtime-only dependencies. Declare the service API and required worker runtime
explicitly, for example in the monorepo:

```kotlin
val portalWorker by sourceSets.creating
dependencies {
    implementation(project(":service-api"))
    "portalWorkerImplementation"(project(":service-api"))
    "portalWorkerImplementation"(project(":portals:worker"))
}
portalCodegen { workerSourceSet.set("portalWorker") }
```

The host JAR contains stubs/manifests and opaque bundle bytes, not directly loadable
guest dispatchers. This separates classpaths; environment authority and required
generation-bound readiness are distinct launch contracts. Receipt-backed generation
readiness and immutable operator launch profiles are implemented. See the
[P3 launch contract](../enforcer/process-portal-design.md#required-operator-launch-profiles-p3)
for inherited-compatible defaults, explicit trusted operator preparation, required named
selection, closed noncredential marker/resource checks,
versioned authorization and ownership limits. C4 real-object pinning between hashing,
installation and class loading and actual production launch/cgroup approval remain separate gates.

The historical worker-classpath system property is accepted only by the
repository's marked test execution. Production `ProcessBroker` startup requires
a non-empty classpath supplied by the verified runtime artifact path.

Extraction is transactional: it is staged beneath the cache and published only
after every entry succeeds. Bundle entries are bounded in count and expanded
size, reject directory and traversal paths, and cannot escape the staging
directory. A missing artifact, incorrect digest, malformed archive, or bundle
without worker JARs prevents worker startup.

This separation matters even for first-party code. It makes the exact worker
launch inputs reviewable and reproducible, keeps accidental host-only runtime
dependencies out of the child, and preserves the later option to distribute a
curated worker runtime without changing service contracts.

`PortalServiceId` is the stable explicit selector for multiple intentional
implementations of a contract. A lookup without an ID succeeds only if exactly
one binding exists. A runtime rejects duplicate IDs and duplicate default
bindings before creating a worker.

## Process and ownership rules

Runtime configuration copies manifest/profile/artifact collections; later caller
mutation cannot change validated lazy startup. Application acquisition ownership is
registered before broker creation/startup. Close stops admission/publication, joins
pending acquisition and retains failed cleanup owners for a later retry. Existing
proxies check runtime admission before a call, and fatal startup/rollback identity is
preserved. Broker process/native retirement continues to use its own lifecycle.

- The host resolves generated stubs only. It must neither initialize nor
  construct a guest implementation.
- Newly generated host stubs and worker dispatchers carry the wire schema
  identity used by the manifest. The host checks its stub before acquiring a
  broker. The worker checks its dispatcher before constructing services.
  Regenerate both artifacts to enable these checks on older bundles.
- The worker verifies its manifest and generated dispatcher after containment
  installs and before it publishes readiness. It constructs each generated
  service through the worker-local registry once per isolation group, then
  binds the generated dispatcher to that exact instance; dispatch never
  performs a second reflective construction.
- Generated registrations use a group-local construction context: a concrete
  collaborator with exactly one public constructor is built in the worker and
  shared within that group. Interfaces, abstract classes, platform types,
  ambiguous constructors, and cycles fail with a collaborator diagnostic;
  they require an explicit worker factory rather than capture of a host object.
- The broker-to-worker capability-FD direction, copy-in/copy-out payload
  semantics, one absolute RPC deadline, and failed-worker retirement remain
  unchanged.
- Missing metadata, worker artifacts, generated stubs, or containment cause a
  clear fail-closed error. There is no in-process implementation fallback.
- Generated request dispatchers and host stubs require canonical wire encodings
  (`0`/`1` booleans, strict UTF-8, duplicate-key-free maps, valid
  UUID/Instant/BigDecimal/enum values), exact expected capability counts, and
  complete payload consumption (`requireExhausted()`) before service entry and
  before worker-slot release/result delivery, raising `PortalMalformedPayloadException` distinctly
  from completed business exceptions and trusted DTO constructor validation. Host stubs run
  wire validation inside the broker while the worker checkout remains
  exclusively owned. A wire validation failure retires the exact offending worker
  and terminally loses a `STATEFUL_SINGLETON` group. Generated result DTOs
  and record values in collections use deferred construction. New contracts use
  built-in value scalars as map keys and reject unqualified keys at generation.
  New clients propagate bounded remote-error envelopes for declared and
  undeclared worker failures. Regenerate older stubs to adopt these rules.
- Generated host stubs (`ProcessBroker.newRequestWriter()`) and worker dispatchers
  (`PortalRequestWriter.forReply()`) stream into the shared bounded `PortalRequestWriter`,
  enforcing configured request/reply byte limits (`PortalFrame.MAX_PAYLOAD` or broker/scoped limits
  via `PortalRequestWriter.withReplyLimit(...)`), per-collection cardinality
  (`PortalCodec.MAX_COLLECTION_ELEMENTS = 16_384`), and aggregate element-traversal budgets with
  checked `Long` arithmetic before buffer allocation, growth, or further element traversal (and
  counting resize, trim, and snapshot scratch buffers in the writer's peak allocation budget).

### Host reply accounting

The broker reserves capacity before worker checkout and dispatch, alongside
existing call admission. Each call reserves four times the configured response
limit for receive copies and eight times that limit plus 32 MiB for decode
storage and generated reconstruction. The group ceiling is 256 MiB and the
shared runtime ceiling is 512 MiB in accounting units. At the default 8 MiB
response limit this admits two concurrent replies per group and four per runtime.
Set a lower `maxResponseBytes` for operations that deliver smaller results.
Capacity exhaustion reports `NOT_STARTED`.

The channel checks the frame length before reading the body. The reply reader
charges primitive operations, context storage, byte and UTF-8 copies, and
collection storage before using those resources. The collection charge includes
temporary entries, deferred closures and the final collection, alongside the
independent aggregate element limit. New generated schemas allow at most
32 nested edges. The work meter applies a quadratic charge to decimal parsing
and limits reply decimal text to 4,096 encoded bytes.

The reservation spans receive, generated wire validation, and generated
materialization for new stubs and bound operations. Wire validation still owns
the worker checkout. DTO construction runs after the worker leaves that checkout.
An unwind on failure or cancellation returns capacity when the thread leaves
the scope. A cancellation result alone does not release an active reservation.
Older generated synchronous stubs retain wire validation accounting and need
regeneration to hold the reservation across deferred construction.

The application owns the result after return or publication. Caller-retained
results and allocations inside arbitrary application callbacks are outside this
accounting. Callback qualification is a separate receiver requirement. Treat
the budget as conservative admission accounting. Measure host headroom under
representative overlapping replies using process RSS, JVM heap/GC telemetry
and native memory telemetry where enabled. A JVM deadline cannot stop arbitrary
application code.

## Initial service modes

`STATEFUL_SINGLETON` means one worker-side instance for an isolation group and
one atomically admitted active invocation. Overlap rejects with NOT_STARTED before
dispatch. Unknown completion or fatal invocation failure terminally loses the group;
later completion cannot reopen it. After that worker dies, the group reports state loss and
requires explicit recreation. `STATELESS` permits independently managed,
explicit capacity replacement, but never replays a call whose completion is
unknown.

## Boundary type hierarchy and DTO validation (CG02)

`BoundaryTypes.kt` enforces a position-safe sealed hierarchy before any source is emitted:

- `Kind.Value` — copied value types (records, POJOs, scalars, `ByteArray`, `List<T>`, and `Map<K, V>`).
  Valid in any position.
- `Kind.Parameter` includes values and direct inbound capabilities (`ReadFd`, `InputSnapshot`).
  Capabilities are valid only as method parameters, never as return types or DTO members.
- `Kind.Result` includes values and `UnitT`. Unit is valid only as a method return kind.

Violations are rejected at resolution time with a path string such as:
`Service.call parameter request field customer.name`

No generator or emitter is ever called with an invalid DTO shape. This ensures that failed
resolution preserves the previous complete generated output and does not initialize any guest
implementation.

### Concrete DTO requirements

DTOs must meet these requirements, in addition to using supported component types:

- It is a concrete (non-abstract) class or Java record.
- If it is a member class: it must be `static` (never a Kotlin `inner class`).
- Its enclosing class (if any) must be `public`.
- It has either: a Java record canonical constructor, or exactly one `public` all-args constructor.
- Each component has a public, type-compatible reader and a usable constructor parameter name.
- None of its serialisable components are nullable (Kotlin `?` or `@Nullable`).
- Generic type arguments are fully resolved (e.g. `List<String>` is accepted; raw `List` is not).

### Generic DTO components

Generic member types (e.g. `record Names(List<String> values)`) are resolved through
`java.lang.reflect.ParameterizedType` before emission. The element type is preserved in the
validated model and drives the generated codec — a `List<String>` member produces a list reader/writer
bound to `String`, not an erased `List`. Type variables that cannot be resolved at resolution time
are rejected.

## Non-goals

This release excludes Spring, remote/pod/sidecar backends, backend plugins,
service discovery, independent deployment versions, host callbacks,
bidirectional FDs, automatic retries, state replication, returned streams,
and arbitrary object identity across the boundary.
