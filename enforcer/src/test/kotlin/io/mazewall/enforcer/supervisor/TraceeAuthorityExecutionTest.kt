package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.*
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readString
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.process.*
import io.mazewall.platform.seccomp.SeccompNotification
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class TraceeAuthorityExecutionTest {
    @Test
    fun `unreadable child exec still validates parent context and retains kernel denial`() {
        val engine = object : NativeEngine by LinuxNative {
            override val fileSystem = object : NativeFileSystem by LinuxNative.fileSystem {
                override fun openat(
                    dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    path: ManagedSegment,
                    flags: OpenFlags,
                ) = openat(dirfd, path, flags, 0)

                override fun openat(
                    dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    path: ManagedSegment,
                    flags: OpenFlags,
                    mode: Int,
                ): NativeResult =
                    if (path.readString(0) == "mem") {
                        LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
                    } else {
                        LinuxNative.fileSystem.openat(dirfd, path, flags, mode)
                    }
            }
        }
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val notification = SeccompNotification(
                    42,
                    LinuxNative.process.gettid().value,
                    Arch.current().audit,
                    Arch.current().execve,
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
                        SupervisorReplyEffect.SecureExecAndReply::class.java,
                        execution.execute(TraceeAuthorityDecision(SupervisorRoute.SecureExec, "/bin/true")),
                    )
                    assertEquals(SupervisorDescriptorResult.Denied(NativeConstants.EACCES), denied.target)
                    assertEquals(0L, denied.capturedEmptyPath)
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
                val roNotif = SeccompNotification(43, tid, arch.audit, arch.openat, longArrayOf(NativeConstants.AT_FDCWD.toLong(), pathAddr, NativeConstants.O_RDONLY.toLong(), 0, 0, 0))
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
                val rwNotif = SeccompNotification(44, tid, arch.audit, arch.openat, longArrayOf(NativeConstants.AT_FDCWD.toLong(), pathAddr, NativeConstants.O_RDWR.toLong(), 0, 0, 0))
                TraceeProcAuthority.capture(tid, LinuxNative).retireAfter { authority ->
                    val exec = TraceeAuthorityExecution(LinuxNative, authority, rwNotif, listOf(javaHome.toString()))
                    assertEquals(SupervisorRoute.AskJvm, exec.prepare().route)
                }
            }
        }
    }
}
