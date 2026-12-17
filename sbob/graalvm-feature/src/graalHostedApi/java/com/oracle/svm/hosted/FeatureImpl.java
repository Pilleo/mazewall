package com.oracle.svm.hosted;

import com.oracle.graal.pointsto.meta.AnalysisUniverse;
import org.graalvm.nativeimage.hosted.Feature;

/** Compile-only mirror of SubstrateVM FeatureImpl$AfterAnalysisAccessImpl. */
public final class FeatureImpl {
    private FeatureImpl() {}

    public static class AfterAnalysisAccessImpl implements Feature.AfterAnalysisAccess {
        private final AnalysisUniverse universe;

        public AfterAnalysisAccessImpl(AnalysisUniverse universe) {
            this.universe = universe;
        }

        public AnalysisUniverse getUniverse() {
            return universe;
        }
    }
}
