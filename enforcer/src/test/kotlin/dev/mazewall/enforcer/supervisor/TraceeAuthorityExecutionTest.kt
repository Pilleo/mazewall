package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readString
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class TraceeAuthorityExecutionTest {
    @Test
    fun `unreadable child exec still validates parent context and retains kernel denial`() {
        val engine = object : NativeEngine by LinuxNative {
            override val memory = object : NativeMemory by LinuxNative.memory {
                override fun processVmReadv(
                    pid: Pid,
                    localIov: ManagedSegment,
                    liovcnt: Long,
                    remoteIov: ManagedSegment,
                    riovcnt: Long,
                    flags: Long,
                ): NativeResult = LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
            }
        }
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val notification = SeccompNotification(
                    42,
                    LinuxNative.process.gettid().value,
                    Arch.current().audit,
                    Arch.current()[Syscall.EXECVE],
                    longArrayOf(arena.allocateFrom("/bin/true").address(), 0, 0, 0, 0, 0),
                )
                TraceeProcAuthority.capture(notification.pid, engine).retireAfter { authority ->
                    val execution = TraceeAuthorityExecution(engine, authority, notification, emptyList())
                    val snapshot = execution.prepare()
                    assertEquals(SupervisorRoute.AskJvm, snapshot.route)
                    assertEquals(
                        ProcessHandle
                        .current()
                        .parent()
                        .orElseThrow()
                        .pid()
                        .toInt(),
                            snapshot.ppid,
                    )
                    assertNull(snapshot.path)
                    val denied = assertInstanceOf(
                        SupervisorReplyEffect.Error::class.java,
                        execution.execute(TraceeAuthorityDecision(SupervisorRoute.Abort(NativeConstants.EPERM, "exec unsupported"), "/bin/true")),
                    )
                    assertEquals(NativeConstants.EPERM, denied.errno)
                }
            }
        }
    }

    @Test
    fun `bypass open pins directory and exact-file roots with RESOLVE_NO_SYMLINKS and routes O_RDWR to AskJvm`() {
        val arch = Arch.current()
        val javaHome =
            java.nio.file.Path
                .of(System.getProperty("java.home"))
                .toRealPath()
        val releaseFile = javaHome.resolve("release")
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val tid = LinuxNative.process.gettid().value
                val pathAddr = arena.allocateFrom(releaseFile.toString()).address()
                // 1. Read-only open under directory bypass root -> InjectFd via pinned root openat2
                val roNotif = SeccompNotification(43, tid, arch.audit, arch[Syscall.OPENAT], longArrayOf(NativeConstants.AT_FDCWD.toLong(), pathAddr, NativeConstants.O_RDONLY.toLong(), 0, 0, 0))
                TraceeProcAuthority.capture(tid, LinuxNative).retireAfter { authority ->
                    val exec = TraceeAuthorityExecution(LinuxNative, authority, roNotif, listOf(javaHome.toString()))
                    assertEquals(SupervisorRoute.InjectFd, exec.prepare().route)
                    val effect = assertInstanceOf(SupervisorReplyEffect.AddFdAndReply::class.java, exec.execute(TraceeAuthorityDecision(SupervisorRoute.InjectFd, null)))
                    effect.descriptor.retire()
                }
                // 2. Read-only open against exact-file bypass root -> InjectFd via pinned parent dir
                TraceeProcAuthority.capture(tid, LinuxNative).retireAfter { authority ->
                    val exec = TraceeAuthorityExecution(LinuxNative, authority, roNotif, listOf(releaseFile.toString()))
                    assertEquals(SupervisorRoute.InjectFd, exec.prepare().route)
                    val effect = assertInstanceOf(SupervisorReplyEffect.AddFdAndReply::class.java, exec.execute(TraceeAuthorityDecision(SupervisorRoute.InjectFd, null)))
                    effect.descriptor.retire()
                }
                // 3. Mutating O_RDWR open under bypass root -> AskJvm (never fast-path InjectFd)
                val rwNotif = SeccompNotification(44, tid, arch.audit, arch[Syscall.OPENAT], longArrayOf(NativeConstants.AT_FDCWD.toLong(), pathAddr, NativeConstants.O_RDWR.toLong(), 0, 0, 0))
                TraceeProcAuthority.capture(tid, LinuxNative).retireAfter { authority ->
                    val exec = TraceeAuthorityExecution(LinuxNative, authority, rwNotif, listOf(javaHome.toString()))
                    assertEquals(SupervisorRoute.AskJvm, exec.prepare().route)
                }
            }
        }
    }

    @Test
    fun `non-bypass JVM-authorized open rejects symlink swap at leaf and preserves EXDEV for absolute RESOLVE_BENEATH`() {
        val arch = Arch.current()
        val tempDir = java.nio.file.Files
            .createTempDirectory("mazewall-open-toctou-")
        try {
            val realDir = java.nio.file.Files
                .createDirectories(tempDir.resolve("dir"))
                .toRealPath()
            val target = java.nio.file.Files
                .writeString(realDir.resolve("file.txt"), "safe")
            val secret = java.nio.file.Files
                .writeString(tempDir.resolve("secret.txt"), "secret")
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val tid = LinuxNative.process.gettid().value
                    val pathAddr = arena.allocateFrom(target.toString()).address()
                    val notif = SeccompNotification(
                        51,
                        tid,
                        arch.audit,
                        arch[Syscall.OPENAT],
                        longArrayOf(NativeConstants.AT_FDCWD.toLong(), pathAddr, NativeConstants.O_RDONLY.toLong(), 0, 0, 0),
                    )
                    TraceeProcAuthority.capture(tid, LinuxNative).retireAfter { authority ->
                        val exec = TraceeAuthorityExecution(LinuxNative, authority, notif, emptyList())
                        assertEquals(SupervisorRoute.AskJvm, exec.prepare().route)
                        java.nio.file.Files
                            .delete(target)
                        java.nio.file.Files
                            .createSymbolicLink(target, secret)
                        val denied = assertInstanceOf(
                            SupervisorReplyEffect.Error::class.java,
                            exec.execute(TraceeAuthorityDecision(SupervisorRoute.InjectFd, null)),
                        )
                        assertEquals(NativeConstants.ELOOP, denied.errno)
                    }
                    // Absolute openat2 with RESOLVE_BENEATH must still return EXDEV.
                    val howSeg = arena.allocate(dev.mazewall.ffi.Layouts.OPEN_HOW_SIZE)
                    howSeg.writeLong(dev.mazewall.ffi.Layouts.OPEN_HOW_FLAGS_OFFSET, NativeConstants.O_RDONLY.toLong())
                    howSeg.writeLong(dev.mazewall.ffi.Layouts.OPEN_HOW_MODE_OFFSET, 0L)
                    howSeg.writeLong(dev.mazewall.ffi.Layouts.OPEN_HOW_RESOLVE_OFFSET, NativeConstants.RESOLVE_BENEATH)
                    val openat2Notif = SeccompNotification(
                        52,
                        tid,
                        arch.audit,
                        arch[Syscall.OPENAT2],
                        longArrayOf(NativeConstants.AT_FDCWD.toLong(), pathAddr, howSeg.address(), dev.mazewall.ffi.Layouts.OPEN_HOW_SIZE, 0, 0),
                    )
                    TraceeProcAuthority.capture(tid, LinuxNative).retireAfter { authority ->
                        val exec = TraceeAuthorityExecution(LinuxNative, authority, openat2Notif, emptyList())
                        assertEquals(SupervisorRoute.AskJvm, exec.prepare().route)
                        val denied = assertInstanceOf(
                            SupervisorReplyEffect.Error::class.java,
                            exec.execute(TraceeAuthorityDecision(SupervisorRoute.InjectFd, null)),
                        )
                        assertEquals(NativeConstants.EXDEV, denied.errno)
                    }
                }
            }
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `exec with invalid relative dirfd fails closed with EBADF during prepare`() {
        val arch = Arch.current()
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val tid = LinuxNative.process.gettid().value
                val pathAddr = arena.allocateFrom("relative-bin").address()
                val notification =
                    SeccompNotification(
                        53,
                        tid,
                        arch.audit,
                        arch[Syscall.EXECVEAT],
                        longArrayOf(Int.MIN_VALUE.toLong(), pathAddr, 0, 0, 0, 0),
                    )
                TraceeProcAuthority.capture(tid, LinuxNative).retireAfter { authority ->
                    val execution = TraceeAuthorityExecution(LinuxNative, authority, notification, emptyList())
                    val failure =
                        org.junit.jupiter.api.Assertions.assertThrows(TraceeAuthorityFailure::class.java) {
                            execution.prepare()
                        }
                    assertEquals(NativeConstants.EBADF, failure.errno)
                }
            }
        }
    }
}
