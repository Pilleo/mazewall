package dev.mazewall.sbob.micronaut;

import dev.mazewall.sbob.annotations.SbobScope;
import dev.mazewall.sbob.micronaut.internal.SbobScopeMetadata;
import io.micronaut.aop.InterceptorBean;
import io.micronaut.aop.MethodInterceptor;
import io.micronaut.aop.MethodInvocationContext;
import io.micronaut.core.type.Argument;
import jakarta.inject.Singleton;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Zero-reflection Micronaut {@link MethodInterceptor} dispatching {@link SbobScope}-annotated
 * bean methods inside {@link SbobMicronautEnclaveDispatcher}.
 */
@Singleton
@InterceptorBean(SbobScope.class)
public class SbobScopeMethodInterceptor implements MethodInterceptor<Object, Object> {
    private final SbobMicronautEnclaveDispatcher dispatcher;

    /** Creates the interceptor wired to {@code dispatcher}. */
    public SbobScopeMethodInterceptor(SbobMicronautEnclaveDispatcher dispatcher) {
        this.dispatcher = dispatcher;
    }

    @Override
    public Object intercept(MethodInvocationContext<Object, Object> context) {
        String entrypointId = resolveEntrypointId(context);
        return dispatcher.execute(entrypointId, context::proceed);
    }

    private static String resolveEntrypointId(MethodInvocationContext<Object, Object> context) {
        String declaredId =
                context.stringValue(SbobScope.class, "id")
                        .map(String::trim)
                        .filter(id -> !id.isEmpty())
                        .or(
                                () ->
                                        context.stringValue(SbobScopeMetadata.class, "id")
                                                .map(String::trim)
                                                .filter(id -> !id.isEmpty()))
                        .orElse("");
        if (!declaredId.isEmpty()) {
            return declaredId;
        }
        String ownerInternal = context.getDeclaringType().getName().replace('.', '/');
        StringBuilder desc = new StringBuilder("(");
        for (Argument<?> arg : context.getArguments()) {
            desc.append(descriptorOf(arg.getType()));
        }
        desc.append(')');
        desc.append(descriptorOf(context.getReturnType().getType()));
        return ownerInternal + "#" + context.getMethodName() + desc;
    }

    private static String descriptorOf(Class<?> type) {
        if (type == void.class) {
            return "V";
        }
        if (type.isPrimitive()) {
            return primitiveDescriptor(type);
        }
        if (type.isArray()) {
            return "[" + descriptorOf(type.getComponentType());
        }
        return "L" + type.getName().replace('.', '/') + ";";
    }

    private static String primitiveDescriptor(Class<?> type) {
        if (type == boolean.class) {
            return "Z";
        }
        if (type == byte.class) {
            return "B";
        }
        if (type == char.class) {
            return "C";
        }
        if (type == short.class) {
            return "S";
        }
        if (type == int.class) {
            return "I";
        }
        if (type == long.class) {
            return "J";
        }
        if (type == float.class) {
            return "F";
        }
        return "D";
    }
}
