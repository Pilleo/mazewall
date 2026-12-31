package dev.mazewall.platform.fd

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.util.concurrent.atomic.AtomicBoolean

/** Single-use evidence attached by the native boundary to a descriptor acquisition result. */
@MazewallInternal
public class NativeDescriptorReceipt private constructor(
    value: Int,
    synthetic: Boolean = false,
) {
    private val descriptor =
        if (synthetic) {
            FileDescriptor.acquiredSynthetic(value, FileDescriptorRole.Generic)
        } else {
            FileDescriptor.acquired(value, FileDescriptorRole.Generic)
        }
    private val consumed = AtomicBoolean()

    @JvmSynthetic
    @MazewallInternal
    public fun <R : FileDescriptorRole> consume(role: R): FileDescriptor<R, FdState.Open, FdOwnership.Owned> {
        check(consumed.compareAndSet(false, true)) { "Native descriptor acquisition receipt has already been consumed" }
        return FileDescriptor.withRole(descriptor, role)
    }

    @MazewallInternal
    public companion object {
        @JvmSynthetic
        @MazewallInternal
        public fun acquired(value: Int): NativeDescriptorReceipt = NativeDescriptorReceipt(value)

        @JvmSynthetic
        @MazewallInternal
        public fun acquired(
            value: Int,
            synthetic: Boolean,
        ): NativeDescriptorReceipt = NativeDescriptorReceipt(value, synthetic)
    }
}

@JvmSynthetic
@MazewallInternal
public fun LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>.recordDescriptorAcquisition(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
    recordDescriptorAcquisition(synthetic = false)

@JvmSynthetic
@MazewallInternal
public fun LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>.recordDescriptorAcquisition(
    synthetic: Boolean,
): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
    if (this is LinuxNative.SyscallResult.Success) {
        require(value in 0L..Int.MAX_VALUE.toLong()) { "Native descriptor result is outside the int range: $value" }
        descriptorReceipts = listOf(NativeDescriptorReceipt.acquired(value.toInt(), synthetic))
    }
    return this
}
