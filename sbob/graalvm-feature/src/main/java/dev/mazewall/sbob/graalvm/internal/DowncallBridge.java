package dev.mazewall.sbob.graalvm.internal;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import org.graalvm.nativeimage.hosted.RuntimeForeignAccess;

/** Internal bridge invoking Java varargs APIs without Kotlin spread-operator array copies. */
final class DowncallBridge {
    private DowncallBridge() {}

    static FunctionDescriptor descriptor(MemoryLayout returnLayout, MemoryLayout[] paramLayouts) {
        if (returnLayout == null) {
            return FunctionDescriptor.ofVoid(paramLayouts);
        }
        return FunctionDescriptor.of(returnLayout, paramLayouts);
    }

    static void register(FunctionDescriptor descriptor, Linker.Option[] options) {
        RuntimeForeignAccess.registerForDowncall(descriptor, (Object[]) options);
    }
}
