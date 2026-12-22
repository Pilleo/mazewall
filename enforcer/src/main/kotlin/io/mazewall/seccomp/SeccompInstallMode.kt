package io.mazewall.seccomp

import io.mazewall.ffi.NativeConstants

/**
 * Closed sum type expressing valid Linux `seccomp(2)` filter installation modes.
 *
 * Combining `SECCOMP_FILTER_FLAG_TSYNC` with `SECCOMP_FILTER_FLAG_NEW_LISTENER` is
 * unrepresentable at compile time because no variant carries both flags.
 */
internal sealed interface SeccompInstallMode {
    fun kernelFlags(): Long

    data object ThreadLocal : SeccompInstallMode {
        override fun kernelFlags(): Long = 0L
    }

    data object ProcessWideTsync : SeccompInstallMode {
        override fun kernelFlags(): Long = NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong()
    }

    data object ThreadLocalWithListener : SeccompInstallMode {
        override fun kernelFlags(): Long = NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER
    }
}
