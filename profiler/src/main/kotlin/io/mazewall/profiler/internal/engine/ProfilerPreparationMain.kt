package io.mazewall.profiler.internal.engine
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.api.SyscallEvent
import io.mazewall.profiler.api.SyscallEventState
import io.mazewall.seccomp.DaemonSecurityAttestation
import io.mazewall.seccomp.UserNotifDaemonRole
import java.io.DataInputStream
import java.io.DataOutputStream

/** Independently terminable remote-memory reader. Stdout is exclusively the private binary pipe. */
internal object ProfilerPreparationMain {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.isEmpty())
        val engine = LinuxNative.snapshot()
        val arch = Arch.current()
        val parentPid =
            ProcessHandle
                .current()
                .parent()
                .orElseThrow()
                .pid()
                .toInt()
        val parentPgid =
            engine.process
                .getpgid(parentPid)
                .getOrThrow("getpgid(parent=$parentPid)")
                .toInt()
        // Linux Landlock's hook_ptrace_access_check forbids a Landlocked task from reading a
        // non-Landlocked tracee via process_vm_readv (-EPERM). Enforce read-only filesystem
        // access via BPF (open/openat write-flag denial + openat2 and FS-mutation EPERM) instead,
        // while keeping PR_SET_DUMPABLE=0 and full /proc/self/task/*/status attestation.
        DaemonSecurityAttestation.lockAndInstall(
            engine = engine,
            arch = arch,
            role = UserNotifDaemonRole.ProfilerPreparation,
            hostTargetPid = parentPid,
            hostTargetPgid = parentPgid,
            installReadOnlyLandlock = false,
            lockNonDumpable = true,
            verifyProcTaskStatus = true,
        )
        // SUPPRESSION-RATIONALE: [host-boundary] Non-owning wrappers over child process stdin/stdout binary protocol pipe.
        @Suppress("MissingUseCall")
        val input = DataInputStream(System.`in`)

        // SUPPRESSION-RATIONALE: [host-boundary] Non-owning wrappers over child process stdin/stdout binary protocol pipe.
        @Suppress("MissingUseCall")
        val output = DataOutputStream(System.out)
        while (true) {
            val request =
                try {
                    ProfilerPreparationProtocol.readRequest(input)
                } catch (_: java.io.EOFException) {
                    return
                }
            val event = NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val notification = request.notification
                    val tid = Tid(notification.pid)
                    val reader = EngineBackedMemoryReader(TraceeMemoryReader.captured(engine))
                    val rawEvent = SyscallEvent<SyscallEventState.Raw>(tid, request.syscallName, notification.args.toList())
                    SyscallPathResolver(reader, SessionEventLedger()).resolve(rawEvent)
                }
            }
            ProfilerPreparationProtocol.writeResponse(output, request, event)
        }
    }
}
