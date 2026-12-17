package com.oracle.graal.pointsto.meta;

import java.util.Collection;
import java.util.Collections;
import java.util.List;

/** Compile-only mirror of GraalVM PointsTo AnalysisUniverse. */
public class AnalysisUniverse {
    private final List<AnalysisType> types;
    private final Collection<AnalysisMethod> methods;

    public AnalysisUniverse(List<AnalysisType> types, Collection<AnalysisMethod> methods) {
        this.types = Collections.unmodifiableList(types);
        this.methods = Collections.unmodifiableCollection(methods);
    }

    public List<AnalysisType> getTypes() {
        return types;
    }

    public Collection<AnalysisMethod> getMethods() {
        return methods;
    }
}
