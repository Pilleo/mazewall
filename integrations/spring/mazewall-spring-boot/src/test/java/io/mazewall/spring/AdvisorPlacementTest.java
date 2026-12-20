package io.mazewall.spring;

import static org.junit.jupiter.api.Assertions.*;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.atomic.AtomicInteger;
import org.aopalliance.intercept.MethodInterceptor;
import org.junit.jupiter.api.Test;
import org.springframework.aop.Advisor;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.aop.support.DefaultPointcutAdvisor;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.interceptor.MatchAlwaysTransactionAttributeSource;
import org.springframework.transaction.interceptor.RuleBasedTransactionAttribute;
import org.springframework.transaction.interceptor.TransactionInterceptor;
import org.springframework.transaction.support.AbstractPlatformTransactionManager;
import org.springframework.transaction.support.DefaultTransactionStatus;
import org.springframework.transaction.support.TransactionSynchronizationManager;

class AdvisorPlacementTest {
    interface Operation { String run(); }
    record Event(String phase, long thread) {}

    /** Dedicated uncontained platform worker: deliberately not a kernel fixture. */
    static final class HostDispatch implements InvocationDispatcher, AutoCloseable {
        final List<Event> events;
        final ThreadLocal<Boolean> active = new ThreadLocal<>();
        Runnable beforeBody = () -> {};
        final ExecutorService worker = Executors.newSingleThreadExecutor(
                Thread.ofPlatform().name("spring-host-proof").inheritInheritableThreadLocals(false).factory());
        HostDispatch(List<Event> events) { this.events = events; }
        public Object call(Body body) throws Throwable {
            if (active.get() != null) return body.proceed();
            events.add(new Event("dispatch", Thread.currentThread().threadId()));
            try {
                return worker.submit(ManagedRuntimeDispatcher.callable(() -> {
                    active.set(true);
                    try {
                        beforeBody.run();
                        return body.proceed();
                    }
                    finally { active.remove(); }
                })).get();
            } catch (ExecutionException failed) { throw failed.getCause(); }
        }
        public void close() { worker.close(); }
    }

    static final class Transactions extends AbstractPlatformTransactionManager {
        final List<Event> events;
        final ThreadLocal<Boolean> running = new ThreadLocal<>();
        Transactions(List<Event> events) { this.events = events; }
        protected Object doGetTransaction() { return running.get() == null ? Boolean.FALSE : Boolean.TRUE; }
        protected boolean isExistingTransaction(Object transaction) { return Boolean.TRUE.equals(transaction); }
        protected void doBegin(Object transaction, TransactionDefinition definition) {
            running.set(true);
            record("begin");
        }
        protected void doCommit(DefaultTransactionStatus status) { record("commit"); }
        protected void doRollback(DefaultTransactionStatus status) { record("rollback"); }
        protected void doCleanupAfterCompletion(Object transaction) { running.remove(); }
        void record(String phase) { events.add(new Event(phase, Thread.currentThread().threadId())); }
    }

    static final class Fixture {
        final List<Event> events;
        final AtomicInteger calls = new AtomicInteger();
        final RuntimeException business = new IllegalArgumentException("business");
        final Operation target;
        final DefaultListableBeanFactory beans = new DefaultListableBeanFactory();
        final BoundInvocationInterceptor boundary;
        final Advisor transaction;
        final Advisor diagnosis;
        final Advisor authorization;
        final ProxyFactory factory;
        final Operation proxy;
        Runnable nested = () -> {};
        Fixture(InvocationDispatcher dispatcher, List<Event> events, boolean fail, boolean deny) {
            this(dispatcher, events, fail, deny, new Transactions(events), factory -> {});
        }
        Fixture(InvocationDispatcher dispatcher, List<Event> events, boolean fail, boolean deny,
                Transactions manager, java.util.function.Consumer<ProxyFactory> configure) {
            this.events = events;
            target = () -> {
                calls.incrementAndGet();
                assertTrue(TransactionSynchronizationManager.isActualTransactionActive());
                record("body");
                nested.run();
                if (fail) throw business;
                return "existing-singleton";
            };
            boundary = BoundInvocationInterceptor.forTrustedHostCharacterization(dispatcher);
            var attributes = new MatchAlwaysTransactionAttributeSource();
            attributes.setTransactionAttribute(new RuleBasedTransactionAttribute());
            transaction = new DefaultPointcutAdvisor(new TransactionInterceptor(manager, attributes));
            diagnosis = new DefaultPointcutAdvisor((MethodInterceptor) invocation -> {
                try { return invocation.proceed(); }
                finally { record("diagnosis"); }
            });
            authorization = new DefaultPointcutAdvisor((MethodInterceptor) invocation -> {
                Object value = invocation.proceed();
                record("authorization");
                if (deny) throw business;
                return value;
            });
            beans.registerSingleton("operation", target);
            factory = new ProxyFactory(beans.getBean("operation", Operation.class));
            factory.addAdvisor(boundary.dispatchAdvisor());
            factory.addAdvisor(transaction);
            factory.addAdvisor(diagnosis);
            factory.addAdvisor(authorization);
            configure.accept(factory);
            factory.setFrozen(true);
            proxy = (Operation) factory.getProxy();
        }
        void bind() throws Exception {
            boundary.bind(proxy, transaction, diagnosis, authorization, List.of(Operation.class.getMethod("run")));
        }
        void record(String phase) { events.add(new Event(phase, Thread.currentThread().threadId())); }
    }

    @Test void cloneKeepsExistingBeanAndFullChainOnWorkerExactlyOnce() throws Throwable {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Fixture fixture = new Fixture(dispatch, events, false, false);
            fixture.bind();
            assertEquals("existing-singleton", fixture.proxy.run());
            assertEquals(1, fixture.calls.get());
            assertEquals(List.of("dispatch", "begin", "body", "authorization", "diagnosis", "commit"),
                    events.stream().map(Event::phase).toList());
            long worker = events.get(1).thread();
            assertNotEquals(Thread.currentThread().threadId(), worker);
            assertTrue(events.subList(1, events.size()).stream().allMatch(event -> event.thread() == worker));
            assertSame(fixture.target, ((org.springframework.aop.framework.Advised) fixture.proxy).getTargetSource().getTarget());
            assertTrue(fixture.beans.isSingleton("operation"));
            assertSame(fixture.target, fixture.beans.getBean("operation"));
            System.out.println("S0 HOST ONLY placement: " + events);
        }
    }

    @Test void businessFailureAndPostAuthorizationDenialRollbackInsideWorker() throws Exception {
        for (boolean fail : List.of(true, false)) {
            List<Event> events = new ArrayList<>();
            try (var dispatch = new HostDispatch(events)) {
                Fixture fixture = new Fixture(dispatch, events, fail, !fail);
                fixture.bind();
                assertSame(fixture.business, assertThrows(IllegalArgumentException.class, fixture.proxy::run));
                assertEquals(1, fixture.calls.get());
                assertEquals("rollback", events.getLast().phase());
                assertTrue(events.subList(1, events.size()).stream().allMatch(event -> event.thread() == events.get(1).thread()));
            }
        }
    }

    @Test void unboundInvocationIsRejectedBeforeBody() {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Fixture fixture = new Fixture(dispatch, events, false, false);
            assertThrows(IllegalStateException.class, fixture.proxy::run);
            assertEquals(0, fixture.calls.get());
        }
    }

    @Test void rejectsWrongOrderUnknownAdviceAndMutableProxyBeforeEntry() {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Fixture reordered = new Fixture(dispatch, events, false, false, new Transactions(events), factory -> {
                Advisor tx = factory.getAdvisors()[1];
                factory.removeAdvisor(tx);
                factory.addAdvisor(0, tx);
            });
            assertThrows(IllegalStateException.class, reordered::bind);
            Fixture unknown = new Fixture(dispatch, events, false, false, new Transactions(events), factory ->
                    factory.addAdvice((MethodInterceptor) invocation -> invocation.proceed()));
            assertThrows(IllegalStateException.class, unknown::bind);
            Fixture mutable = new Fixture(dispatch, events, false, false);
            mutable.factory.setFrozen(false);
            assertThrows(IllegalStateException.class, mutable::bind);
        }
    }

    @Test void changedAdviceFailsBeforeTransactionOrTargetIncludingAfterQueueing() throws Exception {
        for (boolean afterQueue : List.of(false, true)) {
            List<Event> events = new ArrayList<>();
            try (var dispatch = new HostDispatch(events)) {
                Fixture fixture = new Fixture(dispatch, events, false, false);
                fixture.bind();
                Runnable drift = () -> ((DefaultPointcutAdvisor) fixture.diagnosis).setAdvice(
                        (MethodInterceptor) invocation -> invocation.proceed());
                if (afterQueue) dispatch.beforeBody = drift;
                else drift.run();
                assertThrows(IllegalStateException.class, fixture.proxy::run);
                assertEquals(0, fixture.calls.get());
                assertTrue(events.stream().noneMatch(event -> event.phase().equals("begin")));
            }
        }
    }

    @Test void nestedProxyTopologyAndUnproxiedMethodHaveNoProof() throws Exception {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Fixture fixture = new Fixture(dispatch, events, false, false);
            ProxyFactory nested = new ProxyFactory(fixture.proxy);
            for (Advisor advisor : fixture.factory.getAdvisors()) nested.addAdvisor(advisor);
            nested.setFrozen(true);
            Object outer = nested.getProxy();
            assertThrows(IllegalStateException.class, () -> fixture.boundary.bind(outer,
                    fixture.transaction, fixture.diagnosis, fixture.authorization,
                    List.of(Operation.class.getMethod("run"))));
            assertEquals(0, fixture.calls.get());
            assertThrows(IllegalStateException.class, () -> fixture.boundary.bind(fixture.proxy,
                    fixture.transaction, fixture.diagnosis, fixture.authorization,
                    List.of(LazyOperation.class.getMethod("run"))));
        }
    }

    interface LazyOperation { java.util.stream.Stream<String> run(); }

    @Test void actualProxiedLazyReturnIsRejectedBeforeDispatchOrTargetEntry() throws Exception {
        List<Event> events = new ArrayList<>();
        AtomicInteger calls = new AtomicInteger();
        LazyOperation existingSingleton = () -> {
            calls.incrementAndGet();
            return java.util.stream.Stream.of("late-result");
        };
        try (var dispatch = new HostDispatch(events)) {
            Fixture advice = new Fixture(dispatch, events, false, false);
            ProxyFactory factory = new ProxyFactory(existingSingleton);
            factory.addAdvisor(advice.boundary.dispatchAdvisor());
            factory.addAdvisor(advice.transaction);
            factory.addAdvisor(advice.diagnosis);
            factory.addAdvisor(advice.authorization);
            factory.setFrozen(true);
            LazyOperation proxy = (LazyOperation) factory.getProxy();
            assertTrue(((org.springframework.aop.framework.Advised) proxy).isInterfaceProxied(LazyOperation.class));
            IllegalStateException rejected = assertThrows(IllegalStateException.class, () -> advice.boundary.bind(
                    proxy, advice.transaction, advice.diagnosis, advice.authorization,
                    List.of(LazyOperation.class.getMethod("run"))));
            assertTrue(rejected.getMessage().contains("result shape"));
            assertEquals(0, calls.get());
            assertTrue(events.isEmpty());
        }
    }

    @Test void provedNestedBeanCallsUseOneWorkerAndOneDispatch() throws Exception {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Transactions manager = new Transactions(events);
            Fixture inner = new Fixture(dispatch, events, false, false, manager, factory -> {});
            Fixture outer = new Fixture(dispatch, events, false, false, manager, factory -> {});
            inner.bind();
            outer.bind();
            outer.nested = () -> assertEquals("existing-singleton", inner.proxy.run());
            assertEquals("existing-singleton", outer.proxy.run());
            assertEquals(1, inner.calls.get());
            assertEquals(1, outer.calls.get());
            assertEquals(1, events.stream().filter(event -> event.phase().equals("dispatch")).count());
            assertEquals(1, events.stream().filter(event -> event.phase().equals("begin")).count());
            assertEquals(1, events.stream().filter(event -> event.phase().equals("commit")).count());
            long worker = events.get(1).thread();
            assertTrue(events.subList(1, events.size()).stream().allMatch(event -> event.thread() == worker));
            System.out.println("S0 HOST ONLY nested chain: " + events);
        }
    }

    @Test void differentExecutionBindingRejectsNestedBodyWithoutDeadlock() throws Exception {
        List<Event> events = new ArrayList<>();
        try (var first = new HostDispatch(events); var second = new HostDispatch(events)) {
            Fixture inner = new Fixture(second, events, false, false);
            Fixture outer = new Fixture(first, events, false, false);
            inner.bind();
            outer.bind();
            outer.nested = inner.proxy::run;
            assertThrows(IllegalStateException.class, outer.proxy::run);
            assertEquals(0, inner.calls.get());
            assertEquals("rollback", events.getLast().phase());
        }
    }

    @Test void rejectsExternalThreadBoundTransactionAndResources() throws Exception {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Fixture fixture = new Fixture(dispatch, events, false, false);
            fixture.bind();
            TransactionSynchronizationManager.setActualTransactionActive(true);
            try { assertThrows(IllegalStateException.class, fixture.proxy::run); }
            finally { TransactionSynchronizationManager.clear(); }
            Object key = new Object();
            TransactionSynchronizationManager.bindResource(key, new Object());
            try { assertThrows(IllegalStateException.class, fixture.proxy::run); }
            finally { TransactionSynchronizationManager.unbindResource(key); }
            assertEquals(0, fixture.calls.get());
            assertTrue(events.isEmpty());
        }
    }

    @Test void callerRunsDispatcherMustNotInvokeProtectedChain() throws Exception {
        List<Event> events = new ArrayList<>();
        Fixture fixture = new Fixture(InvocationDispatcher.Body::proceed, events, false, false);
        fixture.bind();
        assertThrows(IllegalStateException.class, fixture.proxy::run);
        assertEquals(0, fixture.calls.get());
    }

    @Test void publicEntryOwnsFreshFrozenProxyAroundTheRegisteredBean() throws Exception {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Fixture fixture = new Fixture(dispatch, events, false, false);
            Operation proxy = (Operation) fixture.boundary.createProxy(fixture.beans.getBean("operation"),
                    fixture.transaction, fixture.diagnosis, fixture.authorization,
                    List.of(Operation.class.getMethod("run")));
            assertEquals("existing-singleton", proxy.run());
            assertEquals(1, fixture.calls.get());
            assertTrue(((org.springframework.aop.framework.Advised) proxy).isFrozen());
            assertThrows(IllegalStateException.class, () -> fixture.boundary.createProxy(fixture.target,
                    fixture.transaction, fixture.diagnosis, fixture.authorization,
                    List.of(Operation.class.getMethod("run"))));
            assertEquals(List.of("dispatch", "begin", "body", "authorization", "diagnosis", "commit"),
                    events.stream().map(Event::phase).toList());
        }
    }

    @Test void changedTransactionDefinitionOrPointcutFailsBeforeEntry() throws Exception {
        for (boolean metadata : List.of(false, true)) {
            List<Event> events = new ArrayList<>();
            try (var dispatch = new HostDispatch(events)) {
                Fixture fixture = new Fixture(dispatch, events, false, false);
                fixture.bind();
                if (metadata) {
                    var tx = (TransactionInterceptor) fixture.transaction.getAdvice();
                    var source = (MatchAlwaysTransactionAttributeSource) tx.getTransactionAttributeSource();
                    var changed = new RuleBasedTransactionAttribute();
                    changed.setPropagationBehavior(TransactionDefinition.PROPAGATION_SUPPORTS);
                    source.setTransactionAttribute(changed);
                } else {
                    ((DefaultPointcutAdvisor) fixture.authorization).setPointcut(
                            new org.springframework.aop.support.NameMatchMethodPointcut().addMethodName("other"));
                }
                assertThrows(IllegalStateException.class, fixture.proxy::run);
                assertEquals(0, fixture.calls.get());
                assertTrue(events.isEmpty());
            }
        }
    }

    @Test void virtualCallerOffloadsToPlatformWorker() throws Exception {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events); var callers = Executors.newVirtualThreadPerTaskExecutor()) {
            Fixture fixture = new Fixture(dispatch, events, false, false);
            fixture.bind();
            assertEquals("existing-singleton", callers.submit(fixture.proxy::run).get());
            assertNotEquals(events.getFirst().thread(), events.get(1).thread());
            assertEquals(1, fixture.calls.get());
        }
    }

    @Test void dispatcherCannotReplayTheSpringClone() throws Exception {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            InvocationDispatcher replaying = body -> dispatch.call(() -> {
                body.proceed();
                return body.proceed();
            });
            Fixture fixture = new Fixture(replaying, events, false, false);
            fixture.bind();
            IllegalStateException rejected = assertThrows(IllegalStateException.class, fixture.proxy::run);
            assertTrue(rejected.getMessage().contains("replay"));
            assertEquals(1, fixture.calls.get());
            assertEquals(1, events.stream().filter(event -> event.phase().equals("begin")).count());
        }
    }

    @Test void failedCallClearsBoundaryStateBeforeTheWorkerIsReused() throws Exception {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Fixture failing = new Fixture(dispatch, events, true, false);
            Fixture next = new Fixture(body -> dispatch.call(body), events, false, false);
            failing.bind();
            next.bind();
            assertSame(failing.business, assertThrows(IllegalArgumentException.class, failing.proxy::run));
            assertEquals("existing-singleton", next.proxy.run());
            assertEquals(1, next.calls.get());
            List<Long> bodyThreads = events.stream().filter(event -> event.phase().equals("body"))
                    .map(Event::thread).toList();
            assertEquals(bodyThreads.getFirst(), bodyThreads.getLast());
        }
    }

    @Test void nestedDifferentTransactionManagerHasNoPlacementProof() throws Exception {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Fixture inner = new Fixture(dispatch, events, false, false);
            Fixture outer = new Fixture(dispatch, events, false, false);
            inner.bind();
            outer.bind();
            outer.nested = inner.proxy::run;
            assertThrows(IllegalStateException.class, outer.proxy::run);
            assertEquals(0, inner.calls.get());
            assertEquals("rollback", events.getLast().phase());
        }
    }

    @Test void productionConstructionRejectsArbitrarySharedDispatcherBeforeAnyWork() throws Exception {
        List<Event> events = new ArrayList<>();
        try (var shared = new HostDispatch(events)) {
            assertEquals("unrelated-framework-work", shared.worker.submit(() -> "unrelated-framework-work").get());
            assertThrows(IllegalArgumentException.class, () -> new BoundInvocationInterceptor(shared));
            assertTrue(events.isEmpty());
        }
    }

    @Test void nestedPlatformOffloadRejectsBeforeInnerTransactionAndTarget() throws Exception {
        assertNestedOffloadRejected(false);
    }

    @Test void nestedVirtualOffloadRejectsBeforeInnerTransactionAndTarget() throws Exception {
        assertNestedOffloadRejected(true);
    }

    private static void assertNestedOffloadRejected(boolean virtual) throws Exception {
        List<Event> events = java.util.Collections.synchronizedList(new ArrayList<>());
        try (var first = new HostDispatch(events)) {
            InvocationDispatcher offloading = body -> first.active.get() == null
                    ? first.call(body) : onFreshWorker(virtual, body);
            Transactions manager = new Transactions(events);
            Fixture inner = new Fixture(offloading, events, false, false, manager, factory -> {});
            Fixture outer = new Fixture(offloading, events, false, false, manager, factory -> {});
            inner.bind();
            outer.bind();
            outer.nested = inner.proxy::run;
            assertThrows(IllegalStateException.class, outer.proxy::run);
            assertEquals(0, inner.calls.get());
            assertEquals(1, outer.calls.get());
            assertEquals(1, events.stream().filter(event -> event.phase().equals("begin")).count());
            assertEquals("rollback", events.getLast().phase());
            System.out.println("S0 HOST ONLY rejected nested " + (virtual ? "virtual" : "platform") + ": " + events);
        }
    }

    @Test void topLevelVirtualWorkerRejectsBeforeTransactionAndTarget() throws Exception {
        List<Event> events = new ArrayList<>();
        Fixture fixture = new Fixture(body -> onFreshWorker(true, body), events, false, false);
        fixture.bind();
        assertThrows(IllegalStateException.class, fixture.proxy::run);
        assertEquals(0, fixture.calls.get());
        assertTrue(events.isEmpty());
    }

    private static Object onFreshWorker(boolean virtual, InvocationDispatcher.Body body) throws Throwable {
        FutureTask<Object> result = new FutureTask<>(() -> {
            try { return body.proceed(); }
            catch (Throwable failure) { return AdvisorPlacementTest.<Object, RuntimeException>raise(failure); }
        });
        Thread worker = virtual ? Thread.ofVirtual().name("invalid-virtual-worker").unstarted(result)
                : Thread.ofPlatform().name("invalid-nested-worker").inheritInheritableThreadLocals(false).unstarted(result);
        worker.start();
        try { return result.get(); }
        catch (ExecutionException failure) { throw failure.getCause(); }
        finally { worker.join(); }
    }

    @Test void changedTransactionNameFailsBeforeDispatch() throws Exception {
        assertTransactionMetadataDriftRejected(true);
    }

    @Test void changedTransactionLabelsFailBeforeDispatch() throws Exception {
        assertTransactionMetadataDriftRejected(false);
    }

    private static void assertTransactionMetadataDriftRejected(boolean changeName) throws Exception {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Fixture fixture = new Fixture(dispatch, events, false, false);
            var source = (MatchAlwaysTransactionAttributeSource)
                    ((TransactionInterceptor) fixture.transaction.getAdvice()).getTransactionAttributeSource();
            var original = new RuleBasedTransactionAttribute();
            original.setName("approved-name");
            original.setLabels(new ArrayList<>(List.of(changeName ? "approved-label" : "reviewed, audit")));
            source.setTransactionAttribute(original);
            fixture.bind();
            var changed = new RuleBasedTransactionAttribute();
            changed.setName(changeName ? "changed-name" : "approved-name");
            changed.setLabels(changeName ? List.of("approved-label") : List.of("reviewed", "audit"));
            assertEquals(original.toString(), changed.toString(),
                    "Name is omitted; structurally different labels can have identical descriptions");
            source.setTransactionAttribute(changed);
            assertThrows(IllegalStateException.class, fixture.proxy::run);
            assertEquals(0, fixture.calls.get());
            assertTrue(events.isEmpty());
        }
    }

    interface CheckedOperation { String run() throws java.io.IOException; }

    @Test void declaredCheckedExceptionKeepsIdentityAndDefaultSpringCommitSemantics() throws Exception {
        List<Event> events = new ArrayList<>();
        var failure = new java.io.IOException("checked-business");
        AtomicInteger calls = new AtomicInteger();
        CheckedOperation existingBean = () -> {
            calls.incrementAndGet();
            events.add(new Event("body", Thread.currentThread().threadId()));
            throw failure;
        };
        try (var dispatch = new HostDispatch(events)) {
            Fixture advice = new Fixture(dispatch, events, false, false);
            CheckedOperation proxy = (CheckedOperation) advice.boundary.createProxy(existingBean,
                    advice.transaction, advice.diagnosis, advice.authorization,
                    List.of(CheckedOperation.class.getMethod("run")));
            assertSame(failure, assertThrows(java.io.IOException.class, proxy::run));
            assertEquals(1, calls.get());
            assertEquals(List.of("dispatch", "begin", "body", "diagnosis", "commit"),
                    events.stream().map(Event::phase).toList());
            assertTrue(events.subList(1, events.size()).stream().allMatch(event -> event.thread() == events.get(1).thread()));
            System.out.println("S0 HOST ONLY checked identity: " + events);
        }
    }

    @Test void specificErrorKeepsIdentityAndRollsBackInsideHostWorker() throws Exception {
        List<Event> events = new ArrayList<>();
        Error failure = new LinkageError("specific-fatal-host-error");
        AtomicInteger calls = new AtomicInteger();
        Operation existingBean = () -> {
            calls.incrementAndGet();
            events.add(new Event("body", Thread.currentThread().threadId()));
            throw failure;
        };
        try (var dispatch = new HostDispatch(events)) {
            Fixture advice = new Fixture(dispatch, events, false, false);
            Operation proxy = (Operation) advice.boundary.createProxy(existingBean,
                    advice.transaction, advice.diagnosis, advice.authorization,
                    List.of(Operation.class.getMethod("run")));
            assertSame(failure, assertThrows(LinkageError.class, proxy::run));
            assertEquals(1, calls.get());
            assertEquals(List.of("dispatch", "begin", "body", "diagnosis", "rollback"),
                    events.stream().map(Event::phase).toList());
            assertTrue(events.subList(1, events.size()).stream().allMatch(event -> event.thread() == events.get(1).thread()));
            System.out.println("S0 HOST ONLY error identity: " + events);
        }
    }

    @Test void rejectsConfiguredTransactionManagerBeanNameOnS0Bind() {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Fixture fixture = new Fixture(dispatch, events, false, false);
            TransactionInterceptor tx = (TransactionInterceptor) fixture.transaction.getAdvice();
            fixture.beans.registerSingleton("alternate", new Transactions(events));
            tx.setBeanFactory(fixture.beans);
            tx.setTransactionManagerBeanName("alternate");
            assertThrows(IllegalStateException.class, fixture::bind);
        }
    }

    @Test void rejectsPostBindTransactionManagerBeanNameDriftBeforeTargetEntry() throws Exception {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Fixture fixture = new Fixture(dispatch, events, false, false);
            fixture.bind();
            TransactionInterceptor tx = (TransactionInterceptor) fixture.transaction.getAdvice();
            fixture.beans.registerSingleton("alternate", new Transactions(events));
            tx.setBeanFactory(fixture.beans);
            tx.setTransactionManagerBeanName("alternate");
            assertThrows(IllegalStateException.class, fixture.proxy::run);
            assertEquals(0, fixture.calls.get());
        }
    }

    @org.springframework.beans.factory.annotation.Qualifier("alternate")
    static final class QualifiedTarget implements Operation {
        final AtomicInteger calls = new AtomicInteger();

        @Override
        public String run() {
            calls.incrementAndGet();
            return "qualified";
        }
    }

    @Test void rejectsTargetClassQualifierSubstitutionOnS0Bind() throws Exception {
        List<Event> events = new ArrayList<>();
        try (var dispatch = new HostDispatch(events)) {
            Transactions primary = new Transactions(events);
            Transactions alternate = new Transactions(events);
            DefaultListableBeanFactory beans = new DefaultListableBeanFactory();
            beans.registerSingleton("alternate", alternate);
            var attributes = new MatchAlwaysTransactionAttributeSource();
            attributes.setTransactionAttribute(new RuleBasedTransactionAttribute());
            TransactionInterceptor tx = new TransactionInterceptor(primary, attributes);
            tx.setBeanFactory(beans);
            Advisor transaction = new DefaultPointcutAdvisor(tx);
            Advisor diagnosis = new DefaultPointcutAdvisor((MethodInterceptor) invocation -> invocation.proceed());
            Advisor authorization = new DefaultPointcutAdvisor((MethodInterceptor) invocation -> invocation.proceed());
            BoundInvocationInterceptor boundary = BoundInvocationInterceptor.forTrustedHostCharacterization(dispatch);
            QualifiedTarget qualified = new QualifiedTarget();
            assertThrows(IllegalStateException.class, () -> boundary.createProxy(
                    qualified, transaction, diagnosis, authorization, List.of(Operation.class.getMethod("run"))));
            assertEquals(0, qualified.calls.get());
            assertTrue(events.isEmpty());
        }
    }

    // SUPPRESSION-RATIONALE: [host-boundary] Test helper preserves exact original Throwable identity across reflective invocation.
    @SuppressWarnings("unchecked")
    static <T, E extends Throwable> T raise(Throwable failure) throws E { throw (E) failure; }
}
