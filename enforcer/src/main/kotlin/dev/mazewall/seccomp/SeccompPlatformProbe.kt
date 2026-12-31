package dev.mazewall.seccomp

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.PrctlCommand

/**
 * Dependency-free seccomp capability and OS/architecture probes over [NativeEngine].
 *
 * Isolates [PureJavaBpfEngine], [SeccompInstallationState], and [ProcessFilterInstaller] from
 * [dev.mazewall.enforcer.api.Platform] and Landlock/CET capability snapshots.
 */
internal object SeccompPlatformProbe {
    internal fun isLinux(osName: String = System.getProperty("os.name") ?: ""): Boolean = osName.equals("Linux", ignoreCase = true)

    internal fun validateLinux(osName: String = System.getProperty("os.name") ?: "") {
        if (!isLinux(osName)) {
            throw UnsupportedOperationException("Mazewall requires Linux for kernel-level containment.")
        }
    }

    internal fun isArchitectureSupported(osArch: String = System.getProperty("os.arch") ?: ""): Boolean =
        try {
            val _ = Arch.current(osArch)
            true
        } catch (_: dev.mazewall.platform.syscall.UnsupportedArchitectureException) {
            false
        } catch (_: UnsupportedOperationException) {
            false
        }

    internal fun hasKernelSeccompSupport(native: NativeEngine): Boolean {
        val result = native.process.prctl(PrctlCommand.GetSeccomp)
        return result is LinuxNative.SyscallResult.Success ||
            (result is LinuxNative.SyscallResult.Error && result.errno == NativeConstants.EACCES)
    }

    internal fun isSeccompSanityCheckPassing(native: NativeEngine): Boolean {
        val bogusCheck = native.process.prctl(PrctlCommand.SetSeccomp(mode = -1L))
        return bogusCheck is LinuxNative.SyscallResult.Error && bogusCheck.errno == NativeConstants.EINVAL
    }

    internal fun isSupported(
        native: NativeEngine = LinuxNative.snapshot(),
        osName: String = System.getProperty("os.name") ?: "",
        osArch: String = System.getProperty("os.arch") ?: "",
    ): Boolean =
        isLinux(osName) &&
            hasKernelSeccompSupport(native) &&
            isSeccompSanityCheckPassing(native) &&
            isArchitectureSupported(osArch)

    internal fun isSeccompTsyncSupported(
        native: NativeEngine,
        osName: String = System.getProperty("os.name") ?: "",
        osArch: String = System.getProperty("os.arch") ?: "",
    ): Boolean {
        if (!isSupported(native, osName, osArch)) return false
        val arch = Arch.current(osArch)
        val result =
            native.raw.syscall(
                arch.seccompSyscallNumber.toLong(),
                NativeArg.LongArg(NativeConstants.SECCOMP_SET_MODE_FILTER.toLong()),
                NativeArg.LongArg(NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong()),
                NativeArg.NullArg,
            )
        return result is LinuxNative.SyscallResult.Error && result.errno == NativeConstants.EFAULT
    }
}
