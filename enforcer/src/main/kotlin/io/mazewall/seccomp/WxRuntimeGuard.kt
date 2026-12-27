package io.mazewall.seccomp

/**
 * Runtime detection guard preventing strict W^X (`allowMmapExec = false`) Seccomp filters
 * from being installed inside HotSpot JVMs where JIT code-cache `mmap(PROT_EXEC)` triggers
 * `EPERM -> VMError::report_and_die`.
 */
internal object WxRuntimeGuard {
    private const val GRAALVM_IMAGECODE_PROPERTY = "org.graalvm.nativeimage.imagecode"
    private const val GRAALVM_RUNTIME_VALUE = "runtime"
    private const val SUBSTRATE_VM_NAME = "Substrate VM"

    /** Returns `true` only when executing inside an AOT-compiled GraalVM Native Image (zero `/proc` I/O). */
    fun isSubstrateVm(): Boolean =
        GRAALVM_RUNTIME_VALUE == System.getProperty(GRAALVM_IMAGECODE_PROPERTY) &&
            SUBSTRATE_VM_NAME == System.getProperty("java.vm.name")

    /**
     * Fails closed with [UnsupportedOperationException] if [allowMmapExec] is `false`
     * on a non-Substrate VM runtime (e.g. HotSpot 25).
     */
    fun requireSupported(
        allowMmapExec: Boolean,
        context: String,
        isSubstrateVm: () -> Boolean = ::isSubstrateVm,
    ) {
        if (!allowMmapExec && !isSubstrateVm()) {
            throw UnsupportedOperationException(
                "Strict W^X (allowMmapExec = false) is unsupported on HotSpot JVMs ($context): " +
                    "HotSpot requires mmap(PROT_EXEC) for JIT/code-cache allocations and crashes with " +
                    "VMError::report_and_die on EPERM. Use allowMmapExec = true (RuntimeProfile.HOTSPOT_JIT) " +
                    "or run inside a GraalVM Native Image (Substrate VM).",
            )
        }
    }
}
