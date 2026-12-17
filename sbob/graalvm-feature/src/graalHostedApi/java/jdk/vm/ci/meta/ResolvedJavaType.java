package jdk.vm.ci.meta;

/** Compile-only mirror of JVMCI ResolvedJavaType for GraalVM PointsTo signature erasure. */
public interface ResolvedJavaType {
    String getName();
}
