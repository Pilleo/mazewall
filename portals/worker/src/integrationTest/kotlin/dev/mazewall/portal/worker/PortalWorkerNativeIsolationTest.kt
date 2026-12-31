package dev.mazewall.portal.worker

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.IovecSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.unwrap
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PortalWorkerNativeIsolationTest {
    @Test
    fun `actual worker policy blocks cross process native memory and procfs paths`() {
        val java = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val child =
            ProcessBuilder(
                java,
                "--enable-native-access=ALL-UNNAMED",
                "-cp",
                System.getProperty("java.class.path"),
                "dev.mazewall.portal.worker.PortalWorkerIsolationProbeMain",
                ProcessHandle.current().pid().toString(),
            ).redirectErrorStream(true).start()
        val output = child.inputStream.bufferedReader().readText()
        assertTrue(child.waitFor(30, TimeUnit.SECONDS), "worker isolation probe did not exit")
        assertEquals(0, child.exitValue(), output)
        assertTrue(output.lineSequence().any { it == "PORTAL_WORKER_NATIVE_ISOLATION_OK" }, output)
    }
}

internal object PortalWorkerIsolationProbeMain {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.size == 1)
        val target = args.single().toInt()
        require(target > 1)
        proveNativeCallsReachKernelBeforeContainment()
        require(readProcStatus(target).isNotEmpty())
        require(readProcMaps(target).isNotEmpty())
        require(listProcDescriptors(target).isNotEmpty())

        val receipt = PortalWorkerMain.installWorkerContainment()
        require(crossProcessErrnos(target).all { it == NativeConstants.EPERM }) {
            "worker cross-process syscalls were not uniformly denied with EPERM"
        }
        require(procDenied { readProcStatus(target) })
        require(procDenied { readProcMaps(target) })
        require(procDenied { listProcDescriptors(target) })
        println("PORTAL_WORKER_NATIVE_ISOLATION_OK")
        System.out.flush()
        check(!System.out.checkError())
        java.lang.ref.Reference
            .reachabilityFence(receipt)
    }

    private fun proveNativeCallsReachKernelBeforeContainment() {
        val missing = Int.MAX_VALUE
        val errnos = crossProcessErrnos(missing)
        require(errnos.none { it == NativeConstants.EPERM }) {
            "native isolation probe was already denied before worker containment"
        }
        NativeArena.ofConfined().use { arena ->
            val localBuffer = arena.allocate(8)
            val remoteBuffer = arena.allocate(8)
            val localIov = IovecSegment.of(arena.allocate(Layouts.IOVEC))
            localIov.setIovBase(localBuffer.unwrap)
            localIov.setIovLen(8)
            val remoteIov = IovecSegment.of(arena.allocate(Layouts.IOVEC))
            remoteIov.setIovBase(remoteBuffer.unwrap)
            remoteIov.setIovLen(8)
            val self = Pid(ProcessHandle.current().pid().toInt())
            require(
                LinuxNative.memory.processVmReadv(self, localIov.managed, 1, remoteIov.managed, 1, 0).getOrThrow("self process_vm_readv") == 8L,
            )
            require(
                LinuxNative.memory.processVmWritev(self, localIov.managed, 1, remoteIov.managed, 1, 0).getOrThrow("self process_vm_writev") == 8L,
            )
        }
    }

    private fun crossProcessErrnos(target: Int): List<Int> =
        NativeArena.ofConfined().use { arena ->
            val localBuffer = arena.allocate(8)
            val remoteBuffer = arena.allocate(8)
            val localIov = IovecSegment.of(arena.allocate(Layouts.IOVEC))
            localIov.setIovBase(localBuffer.unwrap)
            localIov.setIovLen(8)
            val remoteIov = IovecSegment.of(arena.allocate(Layouts.IOVEC))
            remoteIov.setIovBase(remoteBuffer.unwrap)
            remoteIov.setIovLen(8)
            listOf(
                errno(
                    LinuxNative.raw.syscall(
                        Arch.current()[Syscall.PTRACE].toLong(),
                        NativeArg.LongArg(NativeConstants.PTRACE_ATTACH),
                        NativeArg.IntArg(target),
                    ),
                ),
                errno(LinuxNative.memory.processVmReadv(Pid(target), localIov.managed, 1, remoteIov.managed, 1, 0)),
                errno(LinuxNative.memory.processVmWritev(Pid(target), localIov.managed, 1, remoteIov.managed, 1, 0)),
                errno(
                    LinuxNative.raw.syscall(
                        Arch.current()[Syscall.PIDFD_GETFD].toLong(),
                        NativeArg.IntArg(-1),
                        NativeArg.IntArg(0),
                        NativeArg.IntArg(0),
                    ),
                ),
            )
        }

    private fun errno(result: LinuxNative.SyscallResult<Long, *>): Int =
        when (result) {
            is LinuxNative.SyscallResult.Error -> result.errno
            is LinuxNative.SyscallResult.Success -> error("cross-process isolation probe unexpectedly succeeded")
        }

    private fun readProcStatus(pid: Int): String = Files.readString(Path.of("/proc/$pid/status"))

    private fun readProcMaps(pid: Int): String = Files.readString(Path.of("/proc/$pid/maps"))

    private fun listProcDescriptors(pid: Int): List<Path> = Files.newDirectoryStream(Path.of("/proc/$pid/fd")).use { it.toList() }

    private fun procDenied(action: () -> Any): Boolean =
        try {
            action()
            false
        } catch (_: AccessDeniedException) {
            true
        }
}
