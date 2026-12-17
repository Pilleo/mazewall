package com.oracle.graal.pointsto.meta;

import jdk.vm.ci.meta.ResolvedJavaType;

/** Compile-only mirror of GraalVM PointsTo AnalysisType. */
public class AnalysisType implements ResolvedJavaType {
    private final String name;
    private final boolean instantiated;
    private final boolean reachable;

    public AnalysisType(String name, boolean instantiated, boolean reachable) {
        this.name = name;
        this.instantiated = instantiated;
        this.reachable = reachable;
    }

    public boolean isInstantiated() {
        return instantiated;
    }

    public boolean isReachable() {
        return reachable;
    }

    public final String getName() {
        return name;
    }
}
