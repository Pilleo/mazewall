package com.oracle.graal.pointsto.meta;

import com.oracle.graal.pointsto.infrastructure.ResolvedSignature;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

/** Compile-only mirror of GraalVM PointsTo AnalysisMethod. */
public class AnalysisMethod {
    private final AnalysisType declaringClass;
    private final String name;
    private final ResolvedSignature<AnalysisType> signature;
    private final int modifiers;
    private final boolean implementationInvoked;
    private final boolean reachable;
    private final List<InvokeInfo> invokes;

    public AnalysisMethod(
            AnalysisType declaringClass,
            String name,
            ResolvedSignature<AnalysisType> signature,
            int modifiers,
            boolean implementationInvoked,
            boolean reachable,
            Collection<AnalysisMethod> callees) {
        this.declaringClass = declaringClass;
        this.name = name;
        this.signature = signature;
        this.modifiers = modifiers;
        this.implementationInvoked = implementationInvoked;
        this.reachable = reachable;
        if (callees.isEmpty()) {
            this.invokes = Collections.emptyList();
        } else {
            List<AnalysisMethod> snapshot = Collections.unmodifiableList(new ArrayList<>(callees));
            this.invokes = Collections.singletonList(() -> snapshot);
        }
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

    public Iterable<? extends InvokeInfo> getInvokes() {
        return Collections.unmodifiableList(invokes);
    }
}
