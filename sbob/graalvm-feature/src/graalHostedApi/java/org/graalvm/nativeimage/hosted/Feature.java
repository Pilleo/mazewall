package org.graalvm.nativeimage.hosted;

/** Compile-only mirror of GraalVM 25 hosted Feature SPI (provided at native-image build time). */
public interface Feature {
    interface FeatureAccess {}

    interface QueryReachabilityAccess extends FeatureAccess {}

    interface DuringSetupAccess extends FeatureAccess {}

    interface BeforeAnalysisAccess extends QueryReachabilityAccess {}

    interface AfterAnalysisAccess extends QueryReachabilityAccess {}

    default void duringSetup(DuringSetupAccess access) {}

    default void beforeAnalysis(BeforeAnalysisAccess access) {}

    default void afterAnalysis(AfterAnalysisAccess access) {}
}
