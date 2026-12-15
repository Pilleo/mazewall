# Explicit synchronous Spring contract (S1/S2)

## S1 binding and ownership

`DomainLifecycle` accepts an application-bootstrapped `ManagedRuntime`, a trusted
`ReviewedOperationArtifact`, finite `DomainLimits`, genuine `PreparedOperationResources`, and a positive drain budget.
Call `start()` explicitly before constructing the binder. It prepares through the
public runtime API, never installs a process baseline or selects a fallback.
`isAutoStartup()` is false. A failed or retired lifecycle requires a new explicit
owner; an incomplete stop retains the old owner and exposes its `DrainReport` for
subsequent draining. Spring's `stop(Runnable)` acknowledges shutdown only after
the lifecycle records complete retirement. During a pending drain, `isRunning()`
keeps the lifecycle visible to Spring shutdown and `isReady()` is false. Use
`isReady()` to sample admission readiness and the dispatch guard to enforce it.

### Application-owned shutdown

The application bootstrap owns the lifecycle, its original runtime and resolution
owners, and every closeable dependency needed by work that can outlive Spring's
shutdown timeout. For example, the
[report application bootstrap](../../../demos/spring-report-api/src/main/java/demo/report/ReportBootstrap.java)
exposes its application-owned JDBC objects as manually registered singletons.
Keep destruction of these objects with the bootstrap. Spring may destroy its
managed beans after the shutdown phase times out, or during a failed refresh.
Bean dependency ordering alone cannot extend that lifetime.

Retain the bootstrap when a bounded stop returns pending. After work can finish,
retry through the original lifecycle with `retryRetirement(budget)` for the
acquisition-owner constructor, or call `stop()` again for the direct-runtime
constructor. Close worker dependencies only after a `Complete` owner result or
`DrainReport.Complete`, respectively. Keep the owner and dependencies available for
diagnosis if the outcome is unknown. The bootstrap must also explicitly stop an
unstarted lifecycle when context creation or refresh fails. Context shutdown
alone cannot retire an owner that Spring never started.

### Dispatch binding

An inactive readiness guard throws `DomainLifecycle.InactiveDomainException`, a
typed `IllegalStateException` subtype. Callers may identify an admission refusal
without parsing diagnostic text. This can also arise at nested entry: an HTTP
request must additionally prove its own body has not entered before labelling the
whole request BUSY/unstarted. Other execution/configuration failures remain failures.

Create a `SpringOperationBinder` per reviewed operation, and install its immutable
`dispatchAdvisor()` in the application's existing `ProxyFactory` before publishing
the bean. Retain the transaction, diagnosis, and authorization advisors after it,
freeze the factory, and register that exact proxy as a singleton. Binding inspects
that registered proxy; it does not replace it, clone its target, or invoke a raw
target. It requires the already-reviewed S0 chain and rejects nested proxy topology.

For the supported JDBC path, `binder.createJdbcProxy(Contract.class, initializedTarget,
authorizationAdvisor)` assembles that same frozen JDK proxy using the exact JDBC
guard supplied to the binder. It retains the target and transaction/diagnosis/
authorization advisors; class contracts and existing proxies reject. It neither
registers the bean nor grants approval. Return it from the application's explicit
`@Bean` method, then bind and validate the actual registered singleton before use.
The application still owns target initialization/destruction and must not expose a
raw target as an alternative protected entry. The manual factory path remains supported.
Proxy creation uses Spring's normal application-loader selection, not the shared
interface's defining loader. An interface in a parent loader need not load Spring;
the actual implementation loader and resources still require exact explicit approval.

Application-owned `Approval` pins the actual registered bean reference, defining
classloader, runtime, externally reviewed deployment resource generation and both BODY and
TRANSACTION_COMPLETION phases. The reviewed document separately pins bean name,
implementation class name, bridged JVM method descriptor and actual finished-JAR SHA-256.
`@MazewallOperation` is a required marker, not policy approval. Call
`validateRequiredBindings` on the explicit protected bean scope before traffic.
Unmatched required annotations/overloads, lazy/scoped/uninitialized beans, final
methods, missing reviews, substituted objects/loaders/bytes and advisor drift fail.
Discovery inspects declared implementation/interface methods across the hierarchy,
including inherited private/protected/package declarations. Required non-public,
static, final or non-interface-mappable declarations reject; they are never silently
optional infrastructure. Unannotated private superclass shadows remain unmarked.
The scalar/string/byte-array synchronous result allowlist is preserved. Qualified
JDBC additionally admits public nongeneric Java records in the exact reviewed
target loader/code-source, with1–16 primitive/boxed primitive/String components,
conventional bytecode field accessors and no serialization hooks. Aggregate string
values are valid Unicode and at most65536 UTF-8 bytes; null references/whole results
are allowed. Arrays/collections/nesting/lazy entities/Kotlin data classes reject.
Shape validation happens at binding; value validation happens inside the worker's
physical transaction before commit. Invalid output is retained and rolled back,
including caught nested invalid output; incompatible rollback/propagation metadata
rejects. S0 without the JDBC guard does not admit records. Erased generic entries
are checked against their actual bridged target result.

Each binder accepts one exact operation descriptor; a bean containing another
required annotated operation is rejected rather than partially protected. Multiple
contexts own independent binders/lifecycles. Direct object access, constructors,
initializers, unrelated executors and unbound infrastructure are outside this scope.

For independently reviewed beans in a common domain, use the explicit
`SpringOperationBinder.inApprovedCommonDomain` factory with the SAME lifecycle and
shared JDBC guard. It requires identical canonical fixed policy/runtime and resource
generation. Each operation still validates its own exact bean, method, hash and
review. The current genuine owner captures one selected Class. Production grouping
rejects another implementation Class, even from the same JAR, rather than pretending
metadata equality includes multiple actual origins. Same selected Class/same reviewed
descriptor may have separately approved singleton identities. A broader multi-origin
owner requires a reviewed core extension. This is trusted grouping, not policy combination.

### Typed preparation and evidence limits

Resolve through the reviewed public core contract during trusted platform bootstrap:

```java
var resources = PreparedOperationResources.resolve(runtimeProfile, reviewedWorkerPolicy,
        actualImplementationClass, strictReadOnlyPaths);
// Compare with EXTERNAL trusted finished-JAR SHA/generation/bean/method expectations.
var artifact = ReviewedOperationArtifact.load(document, trustedReview, expectedBinding);
var lifecycle = new DomainLifecycle(applicationOwnedRuntime, artifact, limits, resources, drainBudget);
lifecycle.start();
```

Resolution captures genuine exact-path/runtime acquisitions and measures the ordinary
finished JAR. The lifecycle calls `runtime.prepare(artifact, limits, resources)` with
that typed owner. Successful construction gives the lifecycle responsibility for an
unclaimed owner; stop-before-start and preparation failure close it. Successful prepare
transfers the owner once to the runtime. Caller close then cannot revoke live workers.
Incomplete drain retains the runtime/owner and is retried explicitly. A caller
result or a bounded `stop()` return supplies no physical retirement evidence.

Production binding compares the selected actual Class/loader, finished-JAR digest and
actual deployment generation, and checks effective member origin. Origin comparison
uses URI value identity without URL-handler/DNS equivalence; different loader
identities and missing/malformed locations reject. The metadata-only lifecycle
constructor has been removed under the approved migration. There is no
fallback when resource resolution or strong preparation rejects. The renamed helper
`classResourceSha256` belongs only to explicit uncontained host characterization;
its hash is never substituted for a production JAR hash. Covered phases and expected
bean/loader remain external trusted configuration.

O_PATH pins objects, not immutable bytes. Validation detects observed changes but
cannot exclude concurrent sibling mutation between validation/execution. Defined
bytecode under agents/redefinition, already-open descriptors/mappings, shared heap
and uncontrolled mount aliases are not attested. The supported first-party deployment
is trusted immutable ordinary JARs with no redefinition and a reviewed supported loader.

Required-binding host characterization factories are package-private and test-only;
they are not public annotation-binding entry points. Public required binding always
requires a genuine-owner lifecycle. The public S0 structural host seam remains explicitly
uncontained and does not supply reviewed required-annotation binding. Internal tests prove
Spring behavior and state-machine semantics. The separate published
[`spring-jdbc` consumer](../../../tests/consumers/spring-jdbc/README.md) supplies the
ordinary-JAR native adoption proof. Its optional Security native variant and
[S3 contract](S3-contract.md) add supported delegation/normal-starter proof, while
executable Boot/exploded acceptance remains open. Unsupported nested/exploded/custom-loader origins reject
through core; task8's extension is not copied or assumed reviewed here.

Historical `TASK5-ADOPTION-PLAN.md` (archived at tag `archive/pre-doc-prune`) specified the follow-up,
transfer/cleanup, selected-Class/common-origin limits and coordinator/root update.
Its initial review dependency is integrated in the supplied task9 baseline; remaining
combined-release gates are explicit.

## S2 qualified synchronous JDBC advice

Register one qualified `DataSourceTransactionManager` or `JdbcTransactionManager`
singleton. Construct a `SpringTransactionGuard(beanFactory, "jdbc", effects)` and
use its `transactionAdvisor()` and `diagnosisAdvisor()` in that order after dispatch.
The transaction advisor is a final subclass of Spring's real interceptor: Spring
retains propagation, savepoint, suspend/resume, commit and rollback behavior; the
selection override pins the actual qualified manager. A normal interceptor's public
manager getter is insufficient because hidden BeanFactory qualification can select
another manager. Unsupported existing transaction advisors are rejected explicitly.
The exact existing configured advisors/proxy are retained at binding and invocation.

Every approved method must use effective annotation-based `@Transactional` metadata
with the exact configured manager qualifier. All seven propagations are admitted;
NESTED requires enabled JDBC savepoints and a driver that actually supports them.
An unsupported driver fails before the nested target body. Effective manager,
datasource reference/configuration, source, attributes, rollback matchers and advisor
identities are rechecked before dispatch and on the worker. Concurrent configuration
mutation/hot reload remains unsupported. JPA, XA and reactive managers are rejected.

External active transactions, synchronization and bound resources are rejected before
the hop. Nested approved calls share the exact physical worker, dispatcher and manager;
cross-domain calls reject. No connections or arbitrary ThreadLocals are transferred.
Production JDBC entry also checks the public invocation evidence's prepared generation
inside the owned worker before transaction entry.

Diagnosis runs inside transaction advice and records the first diagnosed failure for
the logical invocation. An unchecked rollback bridge prevents a diagnosed checked
permission failure from receiving Spring's ordinary checked-business commit behavior.
The original Throwable is restored after transaction completion in host execution;
production core may classify/wrap it while preserving the original cause/evidence.
Fatal Error identity is restored ON THE WORKER before the runtime sees it, preserving
fatal-generation handling. Effective no-rollback rules conflicting with protected
failure semantics reject at binding. Ordinary checked/runtime business semantics
remain Spring's normal semantics.

Catching a library-diagnosed inner failure does not erase it. The guard checks retained
diagnosis plus `Mazewall.currentInvocationEvidence()` and registers a `beforeCommit`
gate at lowest precedence. It prevents commit of still-active supported transactions
when that evidence is observed. `beforeCompletion` is not a rollback veto. Same-order
or later callbacks and unobserved swallowed ERRNO cannot be universally diagnosed;
there is no such detection claim. Generic AccessDenied/EACCES evidence remains inferred.

`SpringTransactionEffects.lastCompletion()` retains ONE immutable report for the most
recently completed supported worker transaction chain, with an invocation ID, worker
ID, transaction/savepoint outcomes, original execution failure and diagnostic. It is
not a complete audit stream, a caller-delivery receipt, or the runtime's physical
`executionEnd()`/cleanup/drain result. Database outcomes come from actual
`afterCompletion` callbacks: COMMITTED, ROLLED_BACK or UNKNOWN. Independently committed
REQUIRES_NEW work stays committed when the outer fails. A savepoint callback indicates
rollback INTENT before JDBC rollback; it does not stamp success/completion. The
exact-manager interceptor brackets Spring's real held-savepoint rollback path and
confirms an unambiguous intent only after successful return. Failed/unobserved/
ambiguous attempts remain UNKNOWN if the outer commits or is uncertain. Confirmed
whole-transaction rollback also confirms undone nested work. Confirmed ancestor
savepoint rollback covers later-created descendants in that same physical transaction;
independent REQUIRES_NEW work has a separate physical owner/map. Savepoint rollback is
separate from outer commit; driver commit uncertainty remains UNKNOWN. AfterCommit failures
remain COMMITTED. Nontransactional/autocommit database work has no fabricated rollback
receipt. Files/network effects have no JDBC rollback guarantee.

### Host evidence

Actual H2 and both supported manager implementations exercise all seven propagations,
normal checked-business commit, runtime-business rollback, nested savepoint rollback,
unsupported savepoints, caught diagnosed checked failures in REQUIRED/REQUIRES_NEW/
NESTED/NOT_SUPPORTED, earlier beforeCommit callback diagnosis, driver commit failure,
afterCommit failure, hidden manager substitution and datasource identity drift.
Caller interruption while the host worker remains active demonstrates why result
delivery and database completion cannot be conflated. This fixture is explicitly
uncontained; native owned-runtime cancellation and kernel denial are separate gates.
Fault-wrapped JDBC tests use the EXACT same datasource for JdbcTemplate and manager,
and assert its transaction resource is bound before transactional SQL. A real
rollback(savepoint) fault caught before outer commit leaves the write present and
its receipt UNKNOWN; combined commit uncertainty remains UNKNOWN. Full outer rollback
and ancestor/descendant rollback use actual SQL-state assertions, preserving independent
REQUIRES_NEW commit. These are real connection/manager tests, not mock assurances.
