package dev.mazewall.ffi.internal;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;

/** Package-private bridge invoking JDK FFM varargs APIs without Kotlin spread-operator array copies. */
final class DowncallLinkerBridge {
    private DowncallLinkerBridge() {}

    static FunctionDescriptor descriptor(MemoryLayout returnLayout, MemoryLayout[] paramLayouts) {
        return FunctionDescriptor.of(returnLayout, paramLayouts);
    }

    @SuppressWarnings("restricted")
    static MethodHandle bind(
        Linker linker,
        MemorySegment symbol,
        FunctionDescriptor descriptor,
        Linker.Option[] options
    ) {
        return linker.downcallHandle(symbol, descriptor, options);
    }

    @SuppressWarnings("restricted")
    static MethodHandle bind(
        Linker linker,
        FunctionDescriptor descriptor,
        Linker.Option[] options
    ) {
        return linker.downcallHandle(descriptor, options);
    }
}
