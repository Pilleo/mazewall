package org.graalvm.nativeimage.hosted;

/** Compile-only mirror of GraalVM 25 RuntimeForeignAccess hosted registration SPI. */
public final class RuntimeForeignAccess {
    private RuntimeForeignAccess() {}

    public static void registerForDowncall(Object desc, Object... options) {}
}
