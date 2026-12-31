package dev.mazewall.spring;

import java.lang.reflect.Method;
import java.net.URISyntaxException;
import org.springframework.aop.support.AopUtils;
import org.springframework.core.BridgeMethodResolver;
import org.springframework.transaction.TransactionDefinition;

/** Package-private helpers for Spring method resolution, physical transaction checks, and code-source origins. */
final class SpringDeploymentSupport {
    private SpringDeploymentSupport() {}

    sealed interface OriginMatch permits OriginMatch.Match, OriginMatch.Mismatch, OriginMatch.Malformed {
        record Match() implements OriginMatch {}
        record Mismatch() implements OriginMatch {}
        record Malformed(URISyntaxException cause) implements OriginMatch {}
    }

    static Method bridgedSpecificMethod(Method method, Class<?> targetClass) {
        return BridgeMethodResolver.findBridgedMethod(AopUtils.getMostSpecificMethod(method, targetClass));
    }

    static boolean isPhysicalTransactionPropagation(int propagation) {
        return switch (propagation) {
            case TransactionDefinition.PROPAGATION_REQUIRED,
                    TransactionDefinition.PROPAGATION_REQUIRES_NEW,
                    TransactionDefinition.PROPAGATION_NESTED,
                    TransactionDefinition.PROPAGATION_MANDATORY -> true;
            default -> false;
        };
    }

    static OriginMatch sameCodeSourceOrigin(Class<?> first, Class<?> second) {
        var firstSource = first.getProtectionDomain().getCodeSource();
        var secondSource = second.getProtectionDomain().getCodeSource();
        if (first.getClassLoader() != second.getClassLoader() || firstSource == null || secondSource == null) {
            return new OriginMatch.Mismatch();
        }
        var firstLocation = firstSource.getLocation();
        var secondLocation = secondSource.getLocation();
        if (firstLocation == null || secondLocation == null) {
            return new OriginMatch.Mismatch();
        }
        try {
            return firstLocation.toURI().equals(secondLocation.toURI())
                    ? new OriginMatch.Match()
                    : new OriginMatch.Mismatch();
        } catch (URISyntaxException malformedOrigin) {
            return new OriginMatch.Malformed(malformedOrigin);
        }
    }
}
