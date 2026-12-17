package com.oracle.graal.pointsto.meta;

import java.util.Collection;

/** Compile-only mirror of GraalVM PointsTo InvokeInfo. */
public interface InvokeInfo {
    Collection<AnalysisMethod> getAllCallees();
}
