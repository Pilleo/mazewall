package com.oracle.graal.pointsto.meta;

import com.oracle.graal.pointsto.infrastructure.ResolvedSignature;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/** Compile-only mirror of GraalVM PointsTo AnalysisMethod. */
public class AnalysisMethod {
    private final AnalysisType declaringClass;
    private final String name;
    private final ResolvedSignature<AnalysisType> signature;
    private final int modifiers;
    private final boolean implementationInvoked;
    private final boolean reachable;
    private final Set<AnalysisMethod> callers;

    public AnalysisMethod(
            AnalysisType declaringClass,
            String name,
            ResolvedSignature<AnalysisType> signature,
            int modifiers,
            boolean implementationInvoked,
            boolean reachable,
            Set<AnalysisMethod> callers) {
        this.declaringClass = declaringClass;
        this.name = name;
        this.signature = signature;
        this.modifiers = modifiers;
        this.implementationInvoked = implementationInvoked;
        this.reachable = reachable;
        this.callers = new LinkedHashSet<>(callers);
    }

    public boolean isImplementationInvoked() {
        return implementationInvoked;
    }

    public boolean isReachable() {
        return reachable;
    }

    public int getModifiers() {
        return modifiers;
    }

    public String getName() {
        return name;
    }

    public AnalysisType getDeclaringClass() {
        return declaringClass;
    }

    public ResolvedSignature<AnalysisType> getSignature() {
        return signature;
    }

    public Set<AnalysisMethod> getCallers() {
        return Collections.unmodifiableSet(callers);
    }
}
