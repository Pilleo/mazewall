package io.mazewall.platform.lifecycle

import io.mazewall.*
import io.mazewall.enforcer.api.*
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.openPath
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.engine.map
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.parallel.Isolated
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

/**
 * All descriptor integers come from real opens this test owns (see
 * FileDescriptorReproductionTest for why invented integers are forbidden:
 * close(int) on a guessed number destroys unrelated JVM resources).
 */
@Isolated
@GuardProcessDescriptors
class FileDescriptorTest {
    companion object {
        context(arena: NativeArena)
        private fun realFd(): Int =
            when (val res = openPath("/dev/null", OpenFlags.RDONLY)) {
                is LinuxNative.SyscallResult.Success -> res.value.toInt()
                else -> error("open(/dev/null) failed: $res")
            }

        private fun <T> withArena(block: NativeArena.() -> T): T = NativeArena.ofConfined().use(block)

        @JvmStatic
        @JvmName("descriptorRoles")
        internal fun descriptorRoles(): Stream<Arguments> =
            Stream.of(
                Arguments.of("generic", FileDescriptorRole.Generic),
                Arguments.of("unix socket", FileDescriptorRole.UnixSocket),
                Arguments.of("ruleset", FileDescriptorRole.Ruleset),
                Arguments.of("O_PATH", FileDescriptorRole.OPath),
                Arguments.of("seccomp notification", FileDescriptorRole.SeccompNotif),
                Arguments.of("pid", FileDescriptorRole.Pid),
                Arguments.of("granted", FileDescriptorRole.Granted),
                Arguments.of("bpf", FileDescriptorRole.Bpf),
            )
    }

    @Test
    fun `adopt produces an ownership-typed descriptor`(): Unit =
        withArena {
            val owned: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned> =
                TestFileDescriptors
                    .adopt(realFd(), FileDescriptorRole.Generic)

            owned.close()
        }

    @Test
    fun `kernel liveness audit distinguishes an open descriptor from a closed descriptor`(): Unit =
        withArena {
            val fd = TestFileDescriptors
                .adopt(realFd(), FileDescriptorRole.Generic)

            assertTrue(FdEpoch.verifyKernelLiveness(fd.value))
            fd.close()
            assertFalse(FdEpoch.verifyKernelLiveness(fd.value))
        }

    @Test
    fun `audit rejects an epoch-live descriptor the kernel has already closed`(): Unit =
        withArena {
            val fd = TestFileDescriptors
                .adopt(realFd(), FileDescriptorRole.Generic)
            val previousAuditSetting = System.getProperty("mazewall.fd.audit")
            try {
                System.setProperty("mazewall.fd.audit", "true")
                fd.close()

                assertFalse(FdEpoch.auditClose(fd.value, fd.generation))
            } finally {
                if (previousAuditSetting == null) {
                    System.clearProperty("mazewall.fd.audit")
                } else {
                    System.setProperty("mazewall.fd.audit", previousAuditSetting)
                }
            }
        }

    @Test
    fun `audit ownership is qualified by descriptor generation`(): Unit =
        withArena {
            val fd = TestFileDescriptors
                .adopt(realFd(), FileDescriptorRole.Generic)

            assertTrue(FdEpoch.isOwnedThroughEpoch(fd.value, fd.generation))
            assertFalse(FdEpoch.isOwnedThroughEpoch(fd.value, fd.generation + 1))

            fd.close()
        }

    @Test
    fun `test FileDescriptor creation and close`(): Unit =
        withArena {
        val fd = TestFileDescriptors
            .adopt(realFd(), FileDescriptorRole.Generic)
        val value = fd.value
        assertEquals(value, fd.value)

        val closed = fd.close()
        assertEquals(value, closed.value)

        assertTrue(closed is FileDescriptor<*, FdState.Closed, FdOwnership>)
        assertTrue(closed.isClosedType())
        assertFalse(closed.isValid)

        // The original Open-typed token must also observe the close so a stale
        // handle cannot pass isValid and be reused as if it were still live.
        assertFalse(fd.isValid)
        assertTrue(fd.isClosedType())

        // COMPILE-TIME SAFETY DEMONSTRATION:
        // The following lines will not compile because 'closed' is typed as FdState.Closed
        // and cannot be closed again or used:
        // closed.close() // Compile error!
        // closed.use { ... } // Compile error!
        // FileDescriptor.INVALID.close() // Compile error!
        // NativeArg.FdArg(closed) // Compile error!
        // LinuxNative.fileSystem.close(closed) // Compile error!
    }

    @Test
    fun `test file descriptor basic properties`(): Unit =
        withArena {
        val shared = realFd()
        val fd1 = TestFileDescriptors
            .adopt(shared, FileDescriptorRole.Generic)
        val fd2 = FileDescriptor.generic(shared)
        val other = realFd()
        val fd3 = TestFileDescriptors
            .adopt(other, FileDescriptorRole.Generic)

        assertEquals(fd1, fd2)
        assertNotEquals(fd1, fd3)
        assertEquals(fd1.hashCode(), fd2.hashCode())

        assertTrue(fd1.toString().contains("fd($shared)"))
        fd1.close()
        fd3.close()
    }

    @Test
    fun `test invalid negative FileDescriptor creation allowed by unsafe`() {
        val fd = TestFileDescriptors
            .replace<FileDescriptorRole.Generic>(-1)
        assertTrue(fd.isInvalid)
        fd.close() // should return immediately
        assertTrue(fd.toString().contains("fd(-1, closed/invalid)"))
    }

    @Test
    fun `open descriptors can be passed as NativeArg FdArg`(): Unit =
        withArena {
        val intFd = realFd()
        val fd = TestFileDescriptors
            .adopt(intFd, FileDescriptorRole.Generic)
        val arg = NativeArg.FdArg(fd)
        assertEquals(intFd.toLong(), arg.asLong)
        // NativeArg.FdArg(fd.close()) does not compile: FdArg requires FdState.Open.
        fd.close()
    }

    @Test
    fun `test use extension function`(): Unit =
        withArena {
        val intFd = realFd()
        val fd = TestFileDescriptors
            .adopt(intFd, FileDescriptorRole.Generic)
        val result = fd.use { openFd ->
            assertEquals(intFd, openFd.value)
            "some-result"
        }
        assertEquals("some-result", result)
    }

    @Test
    fun `use retains the block failure when close also fails`(): Unit =
        withArena {
            val fd = TestFileDescriptors.adopt(realFd(), FileDescriptorRole.Generic)
            val real = LinuxNative.snapshot()
            val fileSystem = object : NativeFileSystem by real.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    throw IllegalStateException("injected close failure")
                }
            }
            LinuxNative.setEngine(
                object : NativeEngine by real {
                    override val fileSystem = fileSystem
                },
            )
            try {
                val failure = org.junit.jupiter.api.assertThrows<IllegalArgumentException> {
                    fd.use { throw IllegalArgumentException("block failed") }
                }
                assertEquals("block failed", failure.message)
                assertTrue(failure.suppressed.any { it.message == "injected close failure" })
            } finally {
                LinuxNative.resetToDefault()
            }
        }

    @Test
    fun `use promotes a fatal close Error over an ordinary block failure`(): Unit =
        withArena {
            val fd = TestFileDescriptors.adopt(realFd(), FileDescriptorRole.Generic)
            val real = LinuxNative.snapshot()
            val fatalError = AssertionError("injected fatal close error")
            val fileSystem = object : NativeFileSystem by real.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    throw fatalError
                }
            }
            LinuxNative.setEngine(
                object : NativeEngine by real {
                    override val fileSystem = fileSystem
                },
            )
            try {
                val thrown = org.junit.jupiter.api.assertThrows<AssertionError> {
                    fd.use { throw java.io.IOException("block io failure") }
                }
                assertSame(fatalError, thrown)
                assertTrue(thrown.suppressed.any { it is java.io.IOException && it.message == "block io failure" })
            } finally {
                LinuxNative.resetToDefault()
            }
        }

    @Test
    fun `use handles identical block and close throwable without self-suppression`(): Unit =
        withArena {
            val fd = TestFileDescriptors.adopt(realFd(), FileDescriptorRole.Generic)
            val real = LinuxNative.snapshot()
            val sharedError = OutOfMemoryError("shared singleton")
            val fileSystem = object : NativeFileSystem by real.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    throw sharedError
                }
            }
            LinuxNative.setEngine(
                object : NativeEngine by real {
                    override val fileSystem = fileSystem
                },
            )
            try {
                val thrown = org.junit.jupiter.api.assertThrows<OutOfMemoryError> {
                    fd.use { throw sharedError }
                }
                assertSame(sharedError, thrown)
                assertEquals(0, thrown.suppressed.size)
            } finally {
                LinuxNative.resetToDefault()
            }
        }

    @Test
    fun `asAutoCloseable closes the owned descriptor`() {
        withArena {
            val fd = TestFileDescriptors.adopt(realFd(), FileDescriptorRole.Generic)
            fd.asAutoCloseable().use { }
            assertFalse(fd.isLiveForIo())
        }
    }

    @Test
    fun `reclaiming the same integer after close is a new generation`(): Unit =
        withArena {
        // Close the lowest-open first; the next open reclaims the same integer.
        val firstInt = realFd()
        val leftover = TestFileDescriptors
            .adopt(firstInt, FileDescriptorRole.Generic)
        leftover.close()

        val reusedInt = realFd()
        val reused = TestFileDescriptors
            .adopt(reusedInt, FileDescriptorRole.Generic)

        assertTrue(reused.isValid)
        assertTrue(reused.isLiveForIo())
        assertFalse(leftover.isValid)
        assertFalse(leftover.isLiveForIo())
        assertNotEquals(leftover, reused)
        reused.close()
    }

    @Test
    fun `concurrent aliases of a live fd share generation`(): Unit =
        withArena {
        val shared = realFd()
        val a = TestFileDescriptors
            .adopt(shared, FileDescriptorRole.Generic)
        val b = FileDescriptor.generic(shared)
        assertEquals(a, b)
        assertTrue(a.isLiveForIo())
        a.close()
        assertFalse(b.isLiveForIo())
    }

    @Test
    fun `role factories mint Open tokens of the declared role`(): Unit =
        withArena {
        val fds = (1..4).map { realFd() }
        val sock = TestFileDescriptors
            .adopt(fds[0], FileDescriptorRole.UnixSocket)
        val ruleset = TestFileDescriptors
            .adopt(fds[1], FileDescriptorRole.Ruleset)
        val opath = TestFileDescriptors
            .adopt(fds[2], FileDescriptorRole.OPath)
        val notif = TestFileDescriptors
            .adopt(fds[3], FileDescriptorRole.SeccompNotif)
        assertTrue(sock.isLiveForIo())
        assertTrue(ruleset.isLiveForIo())
        assertTrue(opath.isLiveForIo())
        assertTrue(notif.isLiveForIo())
        sock.close()
        ruleset.close()
        opath.close()
        notif.close()
    }

    @Test
    fun `FileDescriptor exposes no public integer constructor`() {
        val publicIntCtor =
            FileDescriptor::class.java.declaredConstructors.filter { ctor ->
                java.lang.reflect.Modifier
                    .isPublic(ctor.modifiers) &&
                    ctor.parameterTypes.any { it == Int::class.javaPrimitiveType || it == Int::class.java }
            }
        assertTrue(publicIntCtor.isEmpty(), "public FileDescriptor(int) would mint fake Closed tokens")
    }

    @Test
    fun `AT_FDCWD and ANON sentinels are usable without being live kernel fds`() {
        assertTrue(FileDescriptor.AT_FDCWD.isUsableAsDirfd())
        assertFalse(FileDescriptor.AT_FDCWD.isLiveForIo())
        assertNull(FileDescriptor.AT_FDCWD.ebadfUnlessDirfd())
        assertNotNull(FileDescriptor.AT_FDCWD.ebadfUnlessLive())

        assertTrue(FileDescriptor.ANON.isUsableAsMmapBacking())
        assertFalse(FileDescriptor.ANON.isLiveForIo())
        assertNull(FileDescriptor.ANON.ebadfUnlessMmapBacking())
    }

    @Test
    fun `leftover dirfd and mmap backing fail closed`(): Unit =
        withArena {
        val dirInt = realFd()
        val dir = TestFileDescriptors
            .adopt(dirInt, FileDescriptorRole.OPath)
        dir.close()
        assertNotNull(dir.ebadfUnlessDirfd())
        assertNotNull(dir.ebadfUnlessMmapBacking())

        val liveInt = realFd()
        val live = TestFileDescriptors
            .adopt(liveInt, FileDescriptorRole.OPath)
        assertNull(live.ebadfUnlessDirfd())
        assertNull(live.ebadfUnlessMmapBacking())
        live.close()
    }

    @Test
    fun `dup claims a new generation independent of the source`(): Unit =
        withArena {
        val sourceInt = realFd()
        val source = TestFileDescriptors
            .adopt(sourceInt, FileDescriptorRole.Generic)
        val dupResult = LinuxNative.SyscallResult
            .Success<Long, LinuxNative.SyscallHandledState.Unhandled>(
            sourceInt.toLong(),
        ).claimDupIfNeeded(io.mazewall.ffi.NativeConstants.F_DUPFD)
        assertTrue(dupResult is LinuxNative.SyscallResult.Success)
        val dupInt = (dupResult as LinuxNative.SyscallResult.Success<Long, *>).value.toInt()
        val dup = TestFileDescriptors
            .adopt(dupInt, FileDescriptorRole.Generic)
        assertTrue(dup.isLiveForIo())
        source.close()
        assertTrue(dup.isLiveForIo())
        assertFalse(source.isLiveForIo())
        dup.close()
    }

    @Test
    fun `replace retires leftover generation then claims the integer`(): Unit =
        withArena {
        val intFd = realFd()
        val leftover = TestFileDescriptors
            .adopt(intFd, FileDescriptorRole.Generic)
        leftover.close()
        val replaced = TestFileDescriptors
            .replace<FileDescriptorRole.Generic>(intFd)
        assertTrue(replaced.isLiveForIo())
        assertFalse(leftover.isLiveForIo())
        assertNotEquals(leftover, replaced)
        // The integer is really closed, so the close result is observable EBADF.
        assertThrows<NativeCloseFailure> { replaced.close() }
    }

    @Test
    fun `SCM_RIGHTS adopt after close is a new generation`(): Unit =
        withArena {
        val intFd = realFd()
        val leftover = TestFileDescriptors
            .adopt(intFd, FileDescriptorRole.SeccompNotif)
        leftover.close()
        val received = TestFileDescriptors
            .adopt(intFd, FileDescriptorRole.SeccompNotif)
        assertTrue(received.isLiveForIo())
        assertFalse(leftover.isLiveForIo())
        // The integer is really closed, so the close result is observable EBADF.
        assertThrows<NativeCloseFailure> { received.close() }
    }

    @Test
    fun `granted SCM_RIGHTS adopt is not a seccomp listener role`(): Unit =
        withArena {
        val intFd = realFd()
        val leftover = TestFileDescriptors
            .adopt(intFd, FileDescriptorRole.Granted)
        leftover.close()
        val received = TestFileDescriptors
            .adopt(intFd, FileDescriptorRole.Granted)
        assertEquals(FileDescriptorRole.Granted, received.role)
        assertTrue(received.isLiveForIo())
        assertFalse(leftover.isLiveForIo())
        // The integer is really closed, so the close result is observable EBADF.
        assertThrows<NativeCloseFailure> { received.close() }
    }

    @Test
    fun `adopt of a still-live integer advances generation`(): Unit =
        withArena {
        val liveInt = realFd()
        val leftover = FileDescriptor.generic(liveInt)
        assertTrue(leftover.isLiveForIo())
        val leftoverGeneration = leftover.generation

        val adopted = TestFileDescriptors
            .adopt(liveInt, FileDescriptorRole.Generic)
        assertTrue(adopted.isLiveForIo())
        assertFalse(leftover.isLiveForIo())
        assertNotEquals(leftoverGeneration, adopted.generation)
        assertNotEquals(leftover, adopted)

        val secondInt = realFd()
        val replacedLeftover = FileDescriptor.generic(secondInt)
        val replaced = TestFileDescriptors
            .replace<FileDescriptorRole.Generic>(secondInt)
        assertTrue(replaced.isLiveForIo())
        assertFalse(replacedLeftover.isLiveForIo())
        assertNotEquals(replacedLeftover, replaced)

        adopted.close()
        replaced.close()
    }

    @Test
    fun `poll does not reject reused raw fd integers without typed token`(): Unit =
        withArena {
        val intFd = realFd()
        val fd = TestFileDescriptors
            .adopt(intFd, FileDescriptorRole.Generic)
        fd.close()
        // Raw pollfds are not rejected based solely on historical integer retirement
        assertTrue(FdEpoch.isRetired(intFd))
    }

    @Test
    @Suppress("DEPRECATION_ERROR")
    fun `unsafe on retired fd stays dead`(): Unit =
        withArena {
        val intFd = realFd()
        val fd = TestFileDescriptors
            .adopt(intFd, FileDescriptorRole.Generic)
        fd.close()
        // unsafe on a retired fd should NOT revive it
        val unsafeFd = FileDescriptor.unsafe<FileDescriptorRole.Generic>(intFd)
        assertFalse(unsafeFd.isLiveForIo())
        assertTrue(unsafeFd.isInvalid)
    }

    @Test
    fun `same integer double close does not revive`(): Unit =
        withArena {
        val intFd = realFd()
        val fd1 = TestFileDescriptors
            .adopt(intFd, FileDescriptorRole.Generic)
        val closed1 = fd1.close()
        assertFalse(fd1.isValid)
        assertFalse(closed1.isValid)

        // Reopening /dev/null after the close hands back the same integer -
        // creating a new token must be a new generation.
        val reopened = realFd()
        if (reopened == intFd) {
            val fd2 = TestFileDescriptors
                .adopt(reopened, FileDescriptorRole.Generic)
            assertTrue(fd2.isValid)
            assertNotEquals(fd1, fd2)

            val closed2 = fd2.close()
            assertFalse(fd2.isValid)
            assertFalse(closed2.isValid)

            assertFalse(fd1.isValid)
            assertFalse(closed1.isValid)
        } else {
            // Kernel chose a different integer; the generation-separation property
            // is already covered by `reclaiming the same integer...`.
            assertTrue(FdEpoch.isRetired(intFd))
        }
    }

    @Test
    fun `FdArg constructor is bound to a FileDescriptor not a raw int`() {
        val ctor = NativeArg.FdArg::class.java.declaredConstructors.single()
        assertEquals(1, ctor.parameterCount)
        assertEquals(FileDescriptor::class.java, ctor.parameterTypes.single())
    }

    @ParameterizedTest(name = "{0} factory preserves role across close")
    @MethodSource("descriptorRoles")
    internal fun `verify role factory and lifecycle transition`(
        roleName: String,
        expectedRole: FileDescriptorRole,
    ) = withArena {
            val fd = when (expectedRole) {
                FileDescriptorRole.Generic ->
                    TestFileDescriptors
                    .adopt(realFd(), FileDescriptorRole.Generic)
                FileDescriptorRole.UnixSocket ->
                    TestFileDescriptors
                    .adopt(realFd(), FileDescriptorRole.UnixSocket)
                FileDescriptorRole.Ruleset ->
                    TestFileDescriptors
                    .adopt(realFd(), FileDescriptorRole.Ruleset)
                FileDescriptorRole.OPath ->
                    TestFileDescriptors
                    .adopt(realFd(), FileDescriptorRole.OPath)
                FileDescriptorRole.SeccompNotif ->
                    TestFileDescriptors
                    .adopt(realFd(), FileDescriptorRole.SeccompNotif)
                FileDescriptorRole.Pid ->
                    TestFileDescriptors
                    .adopt(realFd(), FileDescriptorRole.Pid)
                FileDescriptorRole.Granted ->
                    TestFileDescriptors
                    .adopt(realFd(), FileDescriptorRole.Granted)
                FileDescriptorRole.Bpf ->
                    TestFileDescriptors
                    .adopt(realFd(), FileDescriptorRole.Bpf)
                FileDescriptorRole.Pipe ->
                    TestFileDescriptors
                    .adopt(realFd(), FileDescriptorRole.Pipe)
                FileDescriptorRole.Epoll ->
                    TestFileDescriptors
                    .adopt(realFd(), FileDescriptorRole.Epoll)
            }
            assertTrue(fd.isValid, roleName)
            assertFalse(fd.isInvalid, roleName)
            assertEquals(expectedRole, fd.role, roleName)

            val closed = fd.close()
            assertFalse(fd.isValid, roleName)
            assertFalse(closed.isValid, roleName)
            assertTrue(closed.isClosedType(), roleName)
            assertEquals(expectedRole, closed.role, roleName)
        }

    @Test
    fun `creating and discarding Unowned file descriptors does not leak entries in FdEpoch table`(): Unit =
        withArena {
            val intFd = realFd()
            // Clear realFd's active generation from table so intFd is in retired state
            val liveGen = FdEpoch.borrowLiveGeneration(intFd)
            if (liveGen != 0L) {
                FdEpoch.retire(intFd, liveGen)
            }

            val unowned = FileDescriptor.generic(intFd)
            assertFalse(FdEpoch.isLive(intFd, unowned.generation))
            assertTrue(FdEpoch.isRetired(intFd))
            assertEquals(0L, unowned.generation)

            val roleUnowned = FileDescriptor.unixSocket(intFd)
            assertEquals(0L, roleUnowned.generation)
            assertTrue(FdEpoch.isRetired(intFd))
        }

    @Test
    fun `map preserves descriptor receipts on success`(): Unit =
        withArena {
            val res = openPath("/dev/null", OpenFlags.RDONLY)
            assertTrue(res is LinuxNative.SyscallResult.Success)
            val mapped = res.map { it }
            val fd = mapped.getFdOrThrow("mapped getFd")
            assertTrue(fd.isValid)
            fd.close()
        }
}
