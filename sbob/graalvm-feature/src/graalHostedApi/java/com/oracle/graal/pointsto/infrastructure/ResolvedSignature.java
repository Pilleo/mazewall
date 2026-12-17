package com.oracle.graal.pointsto.infrastructure;

import java.util.Collections;
import java.util.List;
import jdk.vm.ci.meta.ResolvedJavaType;

/** Compile-only mirror of GraalVM PointsTo ResolvedSignature. */
public final class ResolvedSignature<T extends ResolvedJavaType> {
    private final List<T> parameterTypes;
    private final T returnType;

    private ResolvedSignature(List<T> parameterTypes, T returnType) {
        this.parameterTypes = parameterTypes;
        this.returnType = returnType;
    }

    public static <T extends ResolvedJavaType> ResolvedSignature<T> fromList(
            List<T> parameterTypes, T returnType) {
        return new ResolvedSignature<>(Collections.unmodifiableList(parameterTypes), returnType);
    }

    public int getParameterCount(boolean includeReceiver) {
        return parameterTypes.size();
    }

    public T getParameterType(int index) {
        return parameterTypes.get(index);
    }

    public T getReturnType() {
        return returnType;
    }
}
