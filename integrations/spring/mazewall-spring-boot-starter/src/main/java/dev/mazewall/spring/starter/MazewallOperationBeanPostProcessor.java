package dev.mazewall.spring.starter;

import dev.mazewall.spring.MazewallOperation;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.springframework.aop.support.AopUtils;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.BeanFactoryAware;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.core.BridgeMethodResolver;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.util.ClassUtils;

/**
 * Scans every bean in the {@link ConfigurableListableBeanFactory} and fails startup closed
 * if any {@link MazewallOperation} method is unbound, final, non-public, static, or lazy.
 */
public final class MazewallOperationBeanPostProcessor
        implements BeanPostProcessor, BeanFactoryAware, SmartInitializingSingleton {
    private final List<MazewallOperationRegistration> registrations;
    private ConfigurableListableBeanFactory beanFactory;

    public MazewallOperationBeanPostProcessor(List<MazewallOperationRegistration> registrations) {
        this.registrations = List.copyOf(Objects.requireNonNull(registrations));
    }

    @Override
    public void setBeanFactory(BeanFactory beanFactory) throws BeansException {
        if (beanFactory instanceof ConfigurableListableBeanFactory configurable) {
            this.beanFactory = configurable;
        }
    }

    @Override
    public Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
        validateBean(beanName, bean);
        return bean;
    }

    @Override
    public void afterSingletonsInstantiated() {
        if (beanFactory == null) return;
        for (String beanName : beanFactory.getBeanDefinitionNames()) {
            BeanDefinition definition = beanFactory.getBeanDefinition(beanName);
            if (definition.isAbstract()) continue;
            Class<?> type = beanFactory.getType(beanName, false);
            if (type == null) continue;
            List<AnnotatedOperation> operations = findOperations(type);
            if (operations.isEmpty()) continue;
            if (definition.isLazyInit()) {
                throw rejected("Lazy @MazewallOperation bean is forbidden: " + beanName
                        + " (" + operations.getFirst().operationId() + ")");
            }
            for (AnnotatedOperation operation : operations) {
                validateOperation(beanName, type, operation);
            }
        }
    }

    private void validateBean(String beanName, Object bean) {
        if (bean == null || beanName == null) return;
        Class<?> targetClass = AopUtils.getTargetClass(bean);
        List<AnnotatedOperation> operations = findOperations(targetClass);
        if (operations.isEmpty()) return;
        if (beanFactory != null && beanFactory.containsBeanDefinition(beanName)) {
            BeanDefinition definition = beanFactory.getMergedBeanDefinition(beanName);
            if (definition.isLazyInit()) {
                throw rejected("Lazy @MazewallOperation bean is forbidden: " + beanName);
            }
        }
        for (AnnotatedOperation operation : operations) {
            validateOperation(beanName, targetClass, operation);
        }
    }

    private void validateOperation(String beanName, Class<?> targetClass, AnnotatedOperation operation) {
        Method method = operation.declaration();
        Method specific = BridgeMethodResolver.findBridgedMethod(AopUtils.getMostSpecificMethod(method, targetClass));
        if (!Modifier.isPublic(method.getModifiers()) || Modifier.isStatic(method.getModifiers())
                || !Modifier.isPublic(specific.getModifiers()) || Modifier.isStatic(specific.getModifiers())) {
            throw rejected("Non-public or static @MazewallOperation method is forbidden: "
                    + beanName + "#" + method.getName());
        }
        if (Modifier.isFinal(specific.getModifiers())) {
            throw rejected("Final @MazewallOperation method cannot be proxied: "
                    + beanName + "#" + specific.getName());
        }
        boolean bound = registrations.stream()
                .anyMatch(registration -> registration.covers(beanName, operation.operationId()));
        if (!bound) {
            throw rejected("Unbound @MazewallOperation method: "
                    + beanName + "#" + specific.getName() + " (operation=" + operation.operationId() + ")");
        }
    }

    private static List<AnnotatedOperation> findOperations(Class<?> targetClass) {
        List<AnnotatedOperation> found = new ArrayList<>();
        for (Class<?> current = targetClass; current != null && current != Object.class; current = current.getSuperclass()) {
            for (Method method : current.getDeclaredMethods()) {
                MazewallOperation marker = AnnotatedElementUtils.findMergedAnnotation(method, MazewallOperation.class);
                if (marker != null) {
                    found.add(new AnnotatedOperation(method, marker.value()));
                }
            }
        }
        Set<Class<?>> interfaces = new LinkedHashSet<>(List.of(ClassUtils.getAllInterfacesForClass(targetClass)));
        for (Class<?> iface : interfaces) {
            for (Method method : iface.getDeclaredMethods()) {
                MazewallOperation marker = AnnotatedElementUtils.findMergedAnnotation(method, MazewallOperation.class);
                if (marker != null) {
                    found.add(new AnnotatedOperation(method, marker.value()));
                }
            }
        }
        return found;
    }

    private record AnnotatedOperation(Method declaration, String operationId) {}

    private static IllegalStateException rejected(String message) {
        return new IllegalStateException("Mazewall operation validation failed: " + message);
    }
}
