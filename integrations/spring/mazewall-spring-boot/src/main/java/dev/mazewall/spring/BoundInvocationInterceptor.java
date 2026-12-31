package dev.mazewall.spring;

import dev.mazewall.enforcer.api.ContainmentViolationDetector;
import dev.mazewall.enforcer.api.execution.InProcessDomain;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import org.aopalliance.aop.Advice;
import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.springframework.aop.Advisor;
import org.springframework.aop.Pointcut;
import org.springframework.aop.ProxyMethodInvocation;
import org.springframework.aop.TargetSource;
import org.springframework.aop.framework.Advised;
import org.springframework.aop.framework.DefaultAdvisorChainFactory;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.aop.framework.ReflectiveMethodInvocation;
import org.springframework.aop.support.AbstractPointcutAdvisor;
import org.springframework.aop.support.AopUtils;
import org.springframework.aop.support.DefaultPointcutAdvisor;
import org.springframework.aop.target.SingletonTargetSource;
import org.springframework.beans.factory.annotation.BeanFactoryAnnotationUtils;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionManager;
import org.springframework.transaction.interceptor.MatchAlwaysTransactionAttributeSource;
import org.springframework.transaction.interceptor.NoRollbackRuleAttribute;
import org.springframework.transaction.interceptor.RollbackRuleAttribute;
import org.springframework.transaction.interceptor.RuleBasedTransactionAttribute;
import org.springframework.transaction.interceptor.TransactionAttribute;
import org.springframework.transaction.interceptor.TransactionAttributeSource;
import org.springframework.transaction.interceptor.TransactionInterceptor;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * Explicit boundary enforcing physical platform-worker dispatch, rollback-on-denial bridging,
 * and once-at-bind-time advisor topology validation without reflective {@code privateLookupIn}.
 */
public final class BoundInvocationInterceptor implements MethodInterceptor {
    private static final ScopedValue<ExecutionContext> ACTIVE = ScopedValue.newInstance();

    private sealed interface TransactionBoundaryMode
            permits TransactionBoundaryMode.SimpleS0, TransactionBoundaryMode.JdbcS2, TransactionBoundaryMode.NonTransactional {
        record SimpleS0() implements TransactionBoundaryMode {}
        record JdbcS2(SpringTransactionGuard guard) implements TransactionBoundaryMode {}
        record NonTransactional() implements TransactionBoundaryMode {}
    }

    private final InvocationDispatcher dispatcher;
    private final TransactionBoundaryMode mode;
    private final Advisor dispatchAdvisor = new DispatchAdvisor(this);
    private volatile Placement proof;
    private Runnable bindingGuard = () -> {};

    /** Production construction requires the final adapter backed by an actual owned runtime/domain. */
    public BoundInvocationInterceptor(InvocationDispatcher dispatcher) {
        this(dispatcher, false, new TransactionBoundaryMode.SimpleS0());
    }

    public BoundInvocationInterceptor(ManagedRuntimeDispatcher dispatcher, SpringTransactionGuard jdbcGuard) {
        this(dispatcher, false, new TransactionBoundaryMode.JdbcS2(Objects.requireNonNull(jdbcGuard)));
    }

    /** Creates a non-transactional boundary for {@code @MazewallOperation} beans without JDBC advice. */
    public static BoundInvocationInterceptor nonTransactional(ManagedRuntimeDispatcher dispatcher) {
        return new BoundInvocationInterceptor(dispatcher, false, new TransactionBoundaryMode.NonTransactional());
    }

    private BoundInvocationInterceptor(InvocationDispatcher dispatcher, boolean trustedHostCharacterization,
                                       TransactionBoundaryMode mode) {
        this.dispatcher = Objects.requireNonNull(dispatcher);
        this.mode = Objects.requireNonNull(mode);
        if (!trustedHostCharacterization && !(dispatcher instanceof ManagedRuntimeDispatcher)) {
            throw new IllegalArgumentException("Production Spring dispatch requires ManagedRuntimeDispatcher; "
                    + "arbitrary dispatch is available only through forTrustedHostCharacterization");
        }
    }

    public static BoundInvocationInterceptor forTrustedHostCharacterization(InvocationDispatcher dispatcher) {
        return new BoundInvocationInterceptor(dispatcher, true, new TransactionBoundaryMode.SimpleS0());
    }

    public static BoundInvocationInterceptor forTrustedHostCharacterization(InvocationDispatcher dispatcher,
                                                                           SpringTransactionGuard jdbcGuard) {
        return new BoundInvocationInterceptor(dispatcher, true,
                new TransactionBoundaryMode.JdbcS2(Objects.requireNonNull(jdbcGuard)));
    }

    public static BoundInvocationInterceptor forTrustedHostCharacterizationNonTransactional(InvocationDispatcher dispatcher) {
        return new BoundInvocationInterceptor(dispatcher, true, new TransactionBoundaryMode.NonTransactional());
    }

    /** Build a fresh frozen proxy around an existing singleton bean, retaining the supplied advice. */
    public synchronized Object createProxy(Object existingBean, Advisor transaction,
                                           Advisor diagnosis, Advisor authorization,
                                           List<Method> methods) throws Exception {
        if (proof != null) throw rejected("Boundary already bound");
        ProxyFactory factory = new ProxyFactory(Objects.requireNonNull(existingBean));
        factory.addAdvisor(dispatchAdvisor);
        factory.addAdvisor(transaction);
        factory.addAdvisor(diagnosis);
        factory.addAdvisor(authorization);
        factory.setFrozen(true);
        Object proxy = factory.getProxy();
        bind(proxy, transaction, diagnosis, authorization, methods);
        return proxy;
    }

    /** Bind a non-transactional frozen proxy around an existing singleton bean. */
    public synchronized Object createNonTransactionalProxy(Object existingBean, Advisor authorization,
                                                           List<Method> methods) throws Exception {
        if (proof != null) throw rejected("Boundary already bound");
        ProxyFactory factory = new ProxyFactory(Objects.requireNonNull(existingBean));
        factory.addAdvisor(dispatchAdvisor);
        if (authorization != null) factory.addAdvisor(authorization);
        factory.setFrozen(true);
        Object proxy = factory.getProxy();
        bindNonTransactional(proxy, authorization, methods);
        return proxy;
    }

    /** Bind the actual registered frozen proxy; configuration installs this guard before publication. */
    synchronized void bindRegisteredProxy(Object proxy, List<Method> methods) throws Exception {
        if (!(proxy instanceof Advised advised) || !advised.isFrozen() || advised.getAdvisors().length < 1
                || advised.getAdvisors()[0] != dispatchAdvisor) {
            throw rejected("Registered frozen proxy must already have this dispatch guard and reviewed advice");
        }
        Advisor[] retained = advised.getAdvisors();
        if (mode instanceof TransactionBoundaryMode.NonTransactional) {
            if (retained.length > 2) {
                throw rejected("Non-transactional proxy supports dispatch and optional authorization advisor only");
            }
            bindNonTransactional(proxy, retained.length == 2 ? retained[1] : null, methods);
            return;
        }
        if (retained.length != 4) {
            throw rejected("Required order: dispatch, transaction, diagnosis, authorization");
        }
        bind(proxy, retained[1], retained[2], retained[3], methods);
    }

    synchronized void requireBindingGuard(Runnable guard) {
        if (proof != null) throw rejected("Cannot replace binding guard after binding");
        bindingGuard = Objects.requireNonNull(guard);
    }

    synchronized void bindNonTransactional(Object proxy, Advisor authorization, List<Method> methods) throws Exception {
        if (proof != null) throw rejected("Boundary already bound");
        Advised advised = requireInspectableProxy(proxy);
        SingletonTargetSource source = (SingletonTargetSource) advised.getTargetSource();
        Object target = requireStaticTarget(source);
        List<Advisor> advisors = List.of(advised.getAdvisors());
        int expected = authorization == null ? 1 : 2;
        if (advisors.size() != expected || advisors.getFirst() != dispatchAdvisor
                || (authorization != null && advisors.get(1) != authorization)) {
            throw rejected("Non-transactional proxy topology mismatch");
        }
        List<Object> advice = advisors.stream().map(a -> (Object) a.getAdvice()).toList();
        if (advice.stream().anyMatch(item -> !(item instanceof MethodInterceptor))
                || advice.stream().distinct().count() != expected) {
            throw rejected("Distinct synchronous interceptors are required");
        }
        if (authorization != null) requireSecurityBridgeIfAuthorized(authorization.getAdvice());
        Set<Method> approved = validateApprovedMethods(advised, target, methods, mode);
        Placement candidate = new Placement(proxy, advised, source, target, advisors, advice,
                approved, null, null, null, Map.of(), bindingGuard, mode);
        candidate.validateTopology();
        proof = candidate;
    }

    synchronized void bind(Object proxy, Advisor transaction, Advisor diagnosis,
                           Advisor authorization, List<Method> methods) throws Exception {
        if (proof != null) throw rejected("Boundary already bound");
        Advised advised = requireInspectableProxy(proxy);
        SingletonTargetSource source = (SingletonTargetSource) advised.getTargetSource();
        Object target = requireStaticTarget(source);
        List<Advisor> advisors = List.of(advised.getAdvisors());
        boolean validTransactionAdvisor = switch (mode) {
            case TransactionBoundaryMode.SimpleS0 ignored ->
                    transaction.getAdvice().getClass() == TransactionInterceptor.class;
            case TransactionBoundaryMode.JdbcS2 s2 ->
                    transaction == s2.guard().transactionAdvisor();
            case TransactionBoundaryMode.NonTransactional ignored -> false;
        };
        if (advisors.size() != 4 || advisors.getFirst() != dispatchAdvisor
                || advisors.get(1) != transaction || advisors.get(2) != diagnosis
                || advisors.get(3) != authorization
                || !validTransactionAdvisor) {
            throw rejected("Required order: dispatch, transaction, diagnosis, authorization");
        }
        if (mode instanceof TransactionBoundaryMode.JdbcS2 s2 && diagnosis != s2.guard().diagnosisAdvisor()) {
            throw rejected("S2 diagnosis must be the exact JDBC commit/evidence guard");
        }
        List<Object> advice = advisors.stream().map(advisor -> (Object) advisor.getAdvice()).toList();
        if (advice.stream().anyMatch(item -> !(item instanceof MethodInterceptor))
                || advice.stream().distinct().count() != 4) {
            throw rejected("Four distinct synchronous interceptors are required");
        }
        requireSecurityBridgeIfAuthorized(advice.get(3));
        Set<Method> approved = validateApprovedMethods(advised, target, methods, mode);
        TransactionInterceptor tx = (TransactionInterceptor) transaction.getAdvice();
        TransactionManager manager = tx.getTransactionManager();
        TransactionAttributeSource attributes = tx.getTransactionAttributeSource();
        boolean attributesAllowed = attributes != null && switch (mode) {
            case TransactionBoundaryMode.SimpleS0 ignored ->
                    attributes.getClass() == MatchAlwaysTransactionAttributeSource.class;
            case TransactionBoundaryMode.JdbcS2 ignored -> true;
            case TransactionBoundaryMode.NonTransactional ignored -> false;
        };
        if (!(manager instanceof PlatformTransactionManager) || !attributesAllowed) {
            throw rejected("S0 requires one explicit synchronous transaction manager and attributes");
        }
        if (mode instanceof TransactionBoundaryMode.SimpleS0
                && BeanFactoryAnnotationUtils.getQualifierValue(target.getClass()) != null) {
            throw rejected("S0 forbids qualified target transaction manager resolution");
        }
        Map<Method, TransactionSnapshot> definitions = approved.stream().collect(Collectors.toUnmodifiableMap(
                method -> method,
                method -> validateTransactionDefinition(attributes, method, target.getClass(), mode, manager, advice.get(3))));
        Placement candidate = new Placement(proxy, advised, source, target, advisors, advice,
                approved, tx, manager, attributes, definitions, bindingGuard, mode);
        candidate.validateTopology();
        proof = candidate;
    }

    private void requireSecurityBridgeIfAuthorized(Object authorizationAdvice) {
        if (isSecurityAuthorizationAdvice(authorizationAdvice)
                && dispatcher instanceof ManagedRuntimeDispatcher owned
                && !owned.hasExplicitSecurityBridge()) {
            throw rejected("Spring Security authorization advice requires an explicit SpringSecurityContextBridge");
        }
    }

    private static boolean isSecurityAuthorizationAdvice(Object advice) {
        if (advice == null) return false;
        if (advice instanceof AuthorizationRollbackContract) return true;
        return advice.getClass().getName().startsWith("org.springframework.security.");
    }

    private static Advised requireInspectableProxy(Object proxy) {
        if (!Proxy.isProxyClass(proxy.getClass()) || !(proxy instanceof Advised advised)) {
            throw rejected("S0 requires an inspectable Spring JDK proxy");
        }
        if (advised.getTargetSource().getClass() != SingletonTargetSource.class) {
            throw rejected("S0 requires an existing static singleton target");
        }
        return advised;
    }

    private static Object requireStaticTarget(SingletonTargetSource source) throws Exception {
        Object target = source.getTarget();
        if (target == null || AopUtils.isAopProxy(target) || target instanceof Advised) {
            throw rejected("Nested proxy topology has no S0 placement proof");
        }
        return target;
    }

    private static Set<Method> validateApprovedMethods(Advised advised, Object target, List<Method> methods,
                                                       TransactionBoundaryMode mode) {
        Set<Method> approved = Set.copyOf(methods);
        if (approved.isEmpty()) throw rejected("No approved synchronous methods");
        for (Method method : approved) {
            Method implementation = SpringDeploymentSupport.bridgedSpecificMethod(method, target.getClass());
            boolean returnAllowed = materialized(implementation.getReturnType()) || switch (mode) {
                case TransactionBoundaryMode.SimpleS0 ignored -> false;
                case TransactionBoundaryMode.JdbcS2 ignored -> implementation.getReturnType().isRecord();
                case TransactionBoundaryMode.NonTransactional ignored -> true;
            };
            if (!method.getDeclaringClass().isInterface()
                    || !advised.isInterfaceProxied(method.getDeclaringClass())
                    || !returnAllowed
                    || (method.isSynthetic() && !method.isBridge())
                    || Arrays.stream(method.getParameterTypes()).anyMatch(
                            type -> type.getName().equals("kotlin.coroutines.Continuation"))) {
                throw rejected("Unproved method or result shape: " + method);
            }
        }
        return approved;
    }

    @Override
    public Object invoke(MethodInvocation invocation) throws Throwable {
        try {
            return invokeProved(invocation);
        } catch (TransactionalFailureBridge bridge) {
            throw bridge.original();
        }
    }

    private Object invokeProved(MethodInvocation invocation) throws Throwable {
        Placement current = proof;
        if (current == null) throw rejected("Boundary has no placement proof");
        if (invocation.getClass() != ReflectiveMethodInvocation.class
                || !(invocation instanceof ProxyMethodInvocation spring)
                || spring.getProxy() != current.proxy || invocation.getThis() != current.target
                || !current.methods.contains(invocation.getMethod())) {
            throw rejected("Invocation does not match the proved singleton/method/proxy");
        }
        current.validateLiveState();
        ExecutionContext active = ACTIVE.isBound() ? ACTIVE.get() : null;
        if (active != null && (active.dispatcher != dispatcher || active.manager != current.manager)) {
            throw rejected("Nested dispatch to a different execution binding or transaction manager");
        }
        if (active == null && (TransactionSynchronizationManager.isActualTransactionActive()
                || TransactionSynchronizationManager.isSynchronizationActive()
                || !TransactionSynchronizationManager.getResourceMap().isEmpty())) {
            throw rejected("Cannot dispatch an external thread-bound transaction/resource");
        }
        MethodInvocation clone = spring.invocableClone();
        AtomicBoolean entered = new AtomicBoolean();
        InvocationDispatcher.Body proceedOnce = () -> {
            if (!entered.compareAndSet(false, true)) throw rejected("Dispatcher attempted invocation replay");
            return preserveFatalIdentity(() -> proceedWithFailureBridge(clone::proceed));
        };
        if (active != null) {
            return dispatcher.call(() -> {
                if (Thread.currentThread() != active.worker || Thread.currentThread().isVirtual()
                        || (ACTIVE.isBound() ? ACTIVE.get() : null) != active) {
                    throw rejected("Nested dispatch must retain the exact active physical worker/context");
                }
                return proceedOnce.proceed();
            });
        }
        Thread caller = Thread.currentThread();
        return dispatcher.call(() -> {
            if (Thread.currentThread() == caller || Thread.currentThread().isVirtual() || ACTIVE.isBound()) {
                throw rejected("Dispatch must leave the caller and enter a clean platform thread");
            }
            if (TransactionSynchronizationManager.isActualTransactionActive()
                    || TransactionSynchronizationManager.isSynchronizationActive()
                    || !TransactionSynchronizationManager.getResourceMap().isEmpty()) {
                throw rejected("Worker has unrelated thread-bound transaction/resources");
            }
            current.validateLiveState();
            return ScopedValue.where(ACTIVE, new ExecutionContext(dispatcher, current.manager, Thread.currentThread())).call(() ->
                    switch (mode) {
                        case TransactionBoundaryMode.SimpleS0 ignored -> {
                            Object result = proceedOnce.proceed();
                            checkObservedFailure();
                            yield result;
                        }
                        case TransactionBoundaryMode.NonTransactional ignored -> proceedOnce.proceed();
                        case TransactionBoundaryMode.JdbcS2 s2 -> preserveFatalIdentity(() -> s2.guard().execute(proceedOnce,
                                dispatcher instanceof ManagedRuntimeDispatcher owned ? owned.generation() : null));
                    });
        });
    }

    private Object proceedWithFailureBridge(InvocationDispatcher.Body body) throws Throwable {
        try {
            Object value = body.proceed();
            if (mode instanceof TransactionBoundaryMode.SimpleS0) {
                checkObservedFailure();
            }
            return value;
        } catch (TransactionalFailureBridge recorded) {
            throw recorded;
        } catch (Throwable failure) {
            if (mode instanceof TransactionBoundaryMode.SimpleS0
                    && SpringTransactionGuard.shouldBridgeToRollback(failure)) {
                throw new TransactionalFailureBridge(failure, ContainmentViolationDetector.diagnose(failure));
            }
            throw failure;
        }
    }

    private static void checkObservedFailure() {
        var evidence = InProcessDomain.currentInvocationEvidence();
        if (evidence != null && evidence.getObservedFailure() != null) {
            Throwable observed = evidence.getObservedFailure();
            throw new TransactionalFailureBridge(observed, ContainmentViolationDetector.diagnose(observed));
        }
    }

    private static Object preserveFatalIdentity(InvocationDispatcher.Body body) throws Throwable {
        try {
            return body.proceed();
        } catch (TransactionalFailureBridge bridge) {
            if (bridge.original() instanceof Error fatal) throw fatal;
            throw bridge;
        }
    }

    private static boolean materialized(Class<?> type) {
        return type.isPrimitive() || type == String.class || type == Boolean.class
                || type == Byte.class || type == Short.class || type == Integer.class
                || type == Long.class || type == Float.class || type == Double.class
                || type == Character.class || type == byte[].class;
    }

    private record ExecutionContext(InvocationDispatcher dispatcher, TransactionManager manager, Thread worker) {}

    private static IllegalStateException rejected(String reason) {
        return new IllegalStateException("Unproved Spring invocation: " + reason);
    }

    private static TransactionSnapshot validateTransactionDefinition(TransactionAttributeSource source, Method method, Class<?> target,
                                                                   TransactionBoundaryMode mode, TransactionManager manager,
                                                                   Object authorizationAdvice) {
        if (mode instanceof TransactionBoundaryMode.JdbcS2 s2) {
            s2.guard().validate(manager, source, method, target);
        }
        TransactionAttribute attribute = source.getTransactionAttribute(method, target);
        if (attribute == null || attribute.getClass() != RuleBasedTransactionAttribute.class) {
            throw rejected("S0 requires explicit unqualified REQUIRED transaction metadata: " + method);
        }
        RuleBasedTransactionAttribute ruleBased = (RuleBasedTransactionAttribute) attribute;
        if (mode instanceof TransactionBoundaryMode.SimpleS0) {
            if (attribute.getPropagationBehavior() != TransactionDefinition.PROPAGATION_REQUIRED
                    || attribute.getQualifier() != null) {
                throw rejected("S0 requires explicit unqualified REQUIRED transaction metadata: " + method);
            }
            SpringTransactionGuard.validateProtectedRollbackRules(ruleBased);
            for (Throwable probe : SpringTransactionGuard.PROTECTED_ROLLBACK_PROBES) {
                if (!ruleBased.rollbackOn(probe)) {
                    throw rejected("SimpleS0 requires rollback rule covering protected failure: " + probe.getClass().getSimpleName());
                }
            }
        }
        if (authorizationAdvice instanceof AuthorizationRollbackContract contract) {
            contract.validateRollback(attribute, method, target);
        }
        return new TransactionSnapshot(attribute.getPropagationBehavior(), attribute.getIsolationLevel(),
                attribute.getTimeout(), attribute.isReadOnly(), attribute.getName(), attribute.getQualifier(),
                ruleBased.getDescriptor(), ruleBased.getTimeoutString(), List.copyOf(attribute.getLabels()),
                ruleBased.getRollbackRules().stream().map(RollbackRuleIdentity::new).toList());
    }

    private record TransactionSnapshot(int propagation, int isolation, int timeout, boolean readOnly,
                                       String name, String qualifier, String descriptor, String timeoutString,
                                       List<String> labels, List<RollbackRuleIdentity> rollbackRules) {}

    private static final class RollbackRuleIdentity {
        private final RollbackRuleAttribute rule;
        RollbackRuleIdentity(RollbackRuleAttribute rule) {
            if (rule.getClass() != RollbackRuleAttribute.class && rule.getClass() != NoRollbackRuleAttribute.class) {
                throw rejected("Unsupported rollback-rule implementation");
            }
            this.rule = rule;
        }
        @Override public boolean equals(Object other) {
            return other instanceof RollbackRuleIdentity identity && rule == identity.rule;
        }
        @Override public int hashCode() { return System.identityHashCode(rule); }
    }

    private record Placement(Object proxy, Advised advised, TargetSource source, Object target,
                             List<Advisor> advisors, List<Object> advice, Set<Method> methods,
                             TransactionInterceptor transaction, TransactionManager manager,
                             TransactionAttributeSource attributes, Map<Method, TransactionSnapshot> definitions,
                             Runnable bindingGuard, TransactionBoundaryMode mode) {
        /** Fast runtime check: binding guard, frozen proxy state, advisor slot identity, and transaction metadata (no chain re-walk or privateLookupIn). */
        void validateLiveState() {
            bindingGuard.run();
            if (!advised.isFrozen() || advised.getTargetSource() != source
                    || advised.isExposeProxy() || advised.isPreFiltered()) {
                throw rejected("Proxy is mutable, replaced, exposed or prefiltered");
            }
            if (transaction != null && (transaction.getTransactionManager() != manager
                    || transaction.getTransactionAttributeSource() != attributes)) {
                throw rejected("Transaction manager or attribute source changed");
            }
            Advisor[] actual = advised.getAdvisors();
            if (actual.length != advisors.size()) throw rejected("Advisor count changed");
            for (int index = 0; index < actual.length; index++) {
                if (actual[index] != advisors.get(index)
                        || (index == 0 ? actual[index].getClass() != DispatchAdvisor.class
                        : actual[index].getClass() != DefaultPointcutAdvisor.class
                        || ((DefaultPointcutAdvisor) actual[index]).getPointcut() != Pointcut.TRUE)
                        || actual[index].getAdvice() != advice.get(index)) {
                    throw rejected("Advisor identity, pointcut or advice changed at " + index);
                }
            }
            if (attributes != null) {
                for (Method method : methods) {
                    if (!validateTransactionDefinition(attributes, method, target.getClass(), mode, manager, advice.get(3))
                            .equals(definitions.get(method))) {
                        throw rejected("Effective transaction definition changed: " + method);
                    }
                }
            }
        }

        /** Full advisor topology verification executed once at bind/freeze time. */
        void validateTopology() {
            validateLiveState();
            Advisor[] actual = advised.getAdvisors();
            if (actual.length != advisors.size()) throw rejected("Advisor count changed");
            for (int index = 0; index < actual.length; index++) {
                if (actual[index] != advisors.get(index)
                        || (index == 0 ? actual[index].getClass() != DispatchAdvisor.class
                        : actual[index].getClass() != DefaultPointcutAdvisor.class
                        || ((DefaultPointcutAdvisor) actual[index]).getPointcut() != Pointcut.TRUE)
                        || actual[index].getAdvice() != advice.get(index)) {
                    throw rejected("Advisor identity, pointcut or advice changed at " + index);
                }
            }
            for (Method method : methods) {
                List<Object> resolved = DefaultAdvisorChainFactory.INSTANCE
                        .getInterceptorsAndDynamicInterceptionAdvice(advised, method, target.getClass());
                if (resolved.size() != advice.size()) throw rejected("Unproved effective chain: " + method);
                for (int index = 0; index < resolved.size(); index++) {
                    if (resolved.get(index) != advice.get(index)) {
                        throw rejected("Unproved effective advice at " + index + " for " + method);
                    }
                }
            }
        }
    }

    private static final class DispatchAdvisor extends AbstractPointcutAdvisor {
        private final Advice advice;
        DispatchAdvisor(Advice advice) { this.advice = advice; }
        @Override public Advice getAdvice() { return advice; }
        @Override public Pointcut getPointcut() { return Pointcut.TRUE; }
    }

    Advisor dispatchAdvisor() { return dispatchAdvisor; }
}
