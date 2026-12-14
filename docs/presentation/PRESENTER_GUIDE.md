# Present mazewall through executable JUnit examples

## Lead with one useful application

Choose **one** independent story for the audience:

1. **Core CLI & supervised agent compartments:** [CLI guide](../../demos/cli-demo/README.md#start-here-an-owned-workspace-read) and [agent compartments](../../demos/agent-sandbox-demo/README.md).
   Start with an approved workspace read beside a real denied sibling open, then show synthetic boundary inputs (`MockAttackLlm`) hitting `OBSERVED_POLICY_DENIAL` under `USER_NOTIF` supervision. Never claim synthetic fixture calls prove live model prompt-injection resistance.
2. **Spring report API:** [guide](../../demos/spring-report-api/README.md).
   Start with its `presentationTest` tour and actual operational-report body,
   request IDs, transaction outcomes and observed audit effects. For normal service,
   prepare the exact finished deployment and separate trusted review; `serve`
   never approves itself. Show 401 before body, approver 200/commit, real denied
   read/rollback, reader 403/post-authorization rollback, then approver recovery.
   Show request-correlated outcomes, readiness refusal on `drain` and actual close
   on `stop`. No filesystem report writes are involved.

Change the CLI workspace fixture or the Spring template, then inspect the actual changed
output. Keep them independent: no combined app or unnecessary dependency in Spring.
For Spring's deployment candidate, `measure` is not a syscall profile and neither flow
auto-updates grants/review or retries refused work.

The guides include ordinary distributions/source kits and synthetic inputs. Do not publish or replace an
operator installation as part of rehearsal. Remote-byte identification and the
actual-human rehearsal remain separate gates. A fixture model proves adapter
execution, not live reasoning, citation truth, or model robustness. The newer
Spring record-result library extension is optional; the headline HTTP path stays String.

## Start with the runnable application paths

For a first evaluation, choose one independent example rather than combining modules:

The core CLI source build needs JDK25/Linux/native permissions and Clang with its
BPF backend because the CLI module also builds profiler resources. Check the
[compiler probe or configured development-image route](../../demos/cli-demo/README.md#start-here-an-owned-workspace-read)
before a clean first run. No profiling permission is needed for the workspace read.

- Core: `./gradlew :demos:cli-demo:runWorkspaceExample --console=plain`.
  [Policy, owned call and expected observations](../../demos/cli-demo/README.md#start-here-an-owned-workspace-read).
- Agent compartments: `./gradlew :demos:agent-sandbox-demo:presentationTest --console=plain`
  using [the agent demo guide](../../demos/agent-sandbox-demo/README.md).
- Spring HTTP API: [report API guide](../../demos/spring-report-api/README.md) with
  finished-JAR review, Spring Security, H2 JDBC, and owned platform workers.
- Spring standalone: the [standalone quickstart](../../demos/spring-boot-sandbox/README.md#start-here-ordinary-report-generation)
  stages explicit local publications, exercises normal `measure-report`/`generate`
  and retains separate `measure`/`verify` negative scenarios. The JUnit harness is
  external authority for private known fixtures only, not production approval.

The primary source files are `WorkspaceExample.kt`, `AgentPresentationTest.kt`,
`ReportService.java`, and the Spring Boot sandbox `ReportService`. Each owning guide separates
that ordinary application code from bootstrap, approval and verification scaffolding and gives
one guided modification. Native support failures remain fatal, not skipped.

## The story (18 minutes plus questions)

1. **Unrestricted behavior (1 minute):** synthetic untrusted input launches a
   process and creates an acquired marker. Show the actual assertion, not an exploit claim.
2. **Syscall and path contracts (3 minutes):** ordinary calculation still works;
   a previously reachable socket is rejected; the declared workspace can be read,
   its readable sibling cannot. Explain Seccomp-BPF versus Landlock.
3. **Discovery (3 minutes):** observe the real named file operation, coverage and
   candidate DSL; a content change proves the protected call rereads it. Missing
   coverage refuses conversion. A profile is not permission for unseen future paths.
4. **Owned execution (3 minutes):** virtual caller → platform worker; declared
   context capture/restoration; finite admission rejects with zero body entry;
   cancelled caller while held cleanup keeps drain Incomplete, then physical end.
5. **Supervised tools (3 minutes):** acquired local HTTP comparison, private-address
   custom CONNECT rejection, authorized analysis vs denied web-stack spawn. This is
   experimental exact-call-path supervision with early VFORK, not shared-heap isolation.
6. **Process Portal (2 minutes):** typed ASCII transformation preserves Unicode;
    actual distinct child/readiness, opaque guest classpath, bounded arguments and joined close;
    immutable diagnostic samples keep delivery and canonical retirement separate.
7. **Framework adoption (3 minutes):** finished Boot report and H2 effects, external
   known-fixture review, transactions/denials/physical end; separately named ordinary-JAR
   optional Security principal/rollback/restoration. Never attribute Security to the Security-free Boot fixture.

Finish with one limitation sentence: **owned thread contracts restrict direct OS
behavior; they do not isolate shared JVM memory or arbitrary hostile Java code.**
Process Portal proof is a bounded first-party service contract. Production review,
launch authority and compatible already-enabled CET remain their own gates.

## Run and inspect

Start from the assigned source checkout with JDK25. Prepare normal builds and native
prerequisites beforehand; use the existing shared verification lock for native/build
commands. A demo is not ready if the selected required tests are skipped or fail.

```bash
./gradlew presentationTest --console=plain --no-configuration-cache
./gradlew :demos:cli-demo:presentationTest --tests '*EnforcementPresentationTest' --console=plain
./gradlew :demos:cli-demo:presentationTest --tests '*ProfilePresentationTest' --console=plain
./gradlew :demos:cli-demo:presentationTest --tests '*OwnedRuntimePresentationTest' --console=plain
./gradlew :demos:agent-sandbox-demo:presentationTest --console=plain
```

The owning tasks select `@Tag("presentation")`, execute fresh (no cached/up-to-date
test result), print successful observations and retain normal XML/HTML reports under
each module's `build/test-results/presentationTest` and `build/reports/tests/presentationTest`.
In an IDE run the individual `@Test` or class; fresh child fixture ownership still applies.
Display names/order are narrative only. Every test also runs independently.

For current published-only examples, prepare a fresh current candidate. The complete
source-bound gate below stages local publications itself and runs ordinary-JAR
Security/JDBC, report API, and finished-Boot showcases plus ownership/negative controls. It owns
its lock internally:

```bash
./gradlew optionalIntegrationCheck --console=plain --no-configuration-cache
# Or supply the exact current repository/version from the manual consumer recipe:
: "${repository:?Set the absolute current publication repository}"
: "${version:?Set its exact producer version}"
./gradlew -p demos/spring-boot-sandbox presentationTest \
  -PconsumerVersion="$version" -PconsumerRepository="$repository" --console=plain --no-configuration-cache
./gradlew -p demos/spring-report-api presentationTest \
  -PconsumerVersion="$version" -PconsumerRepository="$repository" --console=plain --no-configuration-cache
./gradlew -p tests/consumers/spring-jdbc presentationTest -PuseStarter=true \
  -PconsumerVersion="$version" -PconsumerRepository="$repository" --console=plain --no-configuration-cache
./gradlew :demos:vulnerable-web-app:presentationTest --console=plain
```

The Spring parent JUnit fixture acquires private resources, independently approves
its fixed measured candidate, then executes the actual finished-JAR native body.
Tests assert checked effects, real diagnostic lifecycle, actual file bytes and artifact identity. It is
external **test-fixture** authority, not application self-approval or a production reviewer.
The web tests reuse the real bean/HTTP assertions. Its prepared-policy control and
real profiling publication/incomplete refusal are separate owning proofs. Run the
current profile-first native tests for that pipeline; the historical collector-drain
and unresolved-CONNECT defects are not current completion evidence. The core tour does not start Compose or
`./scripts/run_vulnerable_app_demo.sh`.

After preparation, add `--offline` for rehearsal. No live model, public network endpoint,
Compose setup or extra shell runner is required for the core sequence.

## Interpret the outputs honestly

- `INFERRED_PERMISSION_FAILURE` says the controlled JDK operation failed with
  permission evidence; it is not authenticated syscall provenance.
- The supervised agent fixtures require actual `OBSERVED_POLICY_DENIAL` from their
  unchanged handlers. Timeout/unreachable server is not a successful block.
- Process-wide restrictions stay permanent until that fresh JVM exits. Closing a
  runtime retires owned workers; it does not remove filters.
- SQL rollback does not undo file/network/heap effects. Virtual caller completion
  does not establish body/cleanup completion.
- Root aggregation names its included scope. Optional standalone packaging/Security,
  cgroups/native assets and hardware features are never implied by a core green run.

## Rehearsal record

Automated assertions retain ordinary Gradle JUnit XML/HTML reports and owning
backlog/PR source-bound qualification. These are not a human usability rehearsal.
Use the existing [unfamiliar-developer rehearsal item](../internals/backlog/issue-20261013-005319-256-rehearse-the-complete-feature-tour-with-an-unfamil.md):
have an operator-selected actual developer follow the independent quickstarts and
guided changes without undocumented help. Record setup time, confusion, which
files they could adapt, allowed/denied/cleanup observations and live-show timing
separately. Rehearse two fresh offline runs on the presentation host. Human
timing/comprehension, recordings and production/CET approvals remain open until
genuinely observed; no agent result or generated participant replaces them.

For the integration slice, use the Spring applications (`demos/spring-report-api` and `demos/spring-boot-sandbox`). Identify
the actual released artifacts before starting: record resolved versions and JAR
checksums, not only a mutable SNAPSHOT label. Repository credentials remain
operator configuration; an unavailable publication is a blocker, not permission
to substitute a sibling source build. Preparation/download time is recorded
separately from first use and guided modification. After preparation, perform
two fresh offline JVM runs and verify allowed/denied/cleanup observations without
undocumented help or widened permissions. These integration observations alone
do not close the remaining full-tour, recording or hardware acceptance criteria.
