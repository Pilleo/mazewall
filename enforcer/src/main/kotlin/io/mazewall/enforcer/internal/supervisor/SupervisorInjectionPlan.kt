package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.lifecycle.SyscallNumber
import io.mazewall.platform.seccomp.SupervisedKind
import io.mazewall.platform.syscall.Arch

/** Pure classification of the local resource required by an injection route. */
internal sealed interface SupervisorInjectionPlan {
    data class Open(
        val request: SupervisedOpen,
    ) : SupervisorInjectionPlan

    data class Connect(
        val sockaddr: ByteArray,
    ) : SupervisorInjectionPlan {
        override fun equals(other: Any?): Boolean = this === other || (other is Connect && sockaddr.contentEquals(other.sockaddr))

        override fun hashCode(): Int = sockaddr.contentHashCode()
    }

    data object Accept : SupervisorInjectionPlan

    data class Deny(
        val errno: Int = NativeConstants.EPERM,
    ) : SupervisorInjectionPlan

    companion object {
        fun create(
            nr: Int,
            arch: Arch,
            args: LongArray,
            extracted: SyscallArguments,
        ): SupervisorInjectionPlan =
            when (injectTarget(SupervisorNotificationMachine.classify(SyscallNumber(nr), arch))) {
                is InjectTarget.Open ->
                    when (val how = extracted.openHow) {
                        is OpenHowDecode.Rejected -> Deny(how.errno)
                        is OpenHowDecode.Parsed ->
                            extracted.pathStr
                                ?.let { SupervisedOpen.parse(nr, args, it, arch, how.how) }
                                ?.let(::Open)
                                ?: Deny()
                        OpenHowDecode.Absent ->
                            extracted.pathStr
                                ?.let { SupervisedOpen.parse(nr, args, it, arch, null) }
                                ?.let(::Open)
                                ?: Deny()
                    }
                is InjectTarget.Connect -> extracted.sockaddrBytes?.let(::Connect) ?: Deny()
                is InjectTarget.Accept -> Accept
                is InjectTarget.Unsupported -> Deny()
            }
    }
}
