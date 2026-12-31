package dev.mazewall.ffi

import dev.mazewall.platform.syscall.Arch
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class LinuxUapiTypesTest {
    @Test
    fun `UnixFileType classifies all POSIX file types and preserves unknown`() {
        assertEquals(UnixFileType.Regular, UnixFileType.fromMode(0x81A4))
        assertEquals(UnixFileType.Directory, UnixFileType.fromMode(0x41ED))
        assertEquals(UnixFileType.Symlink, UnixFileType.fromMode(0xA1FF))
        assertEquals(UnixFileType.Socket, UnixFileType.fromMode(0xC1FF))
        assertEquals(UnixFileType.Fifo, UnixFileType.fromMode(0x1180))
        assertEquals(UnixFileType.CharDevice, UnixFileType.fromMode(0x21B6))
        assertEquals(UnixFileType.BlockDevice, UnixFileType.fromMode(0x61B0))
        assertEquals(UnixFileType.Unknown(0x3000), UnixFileType.fromMode(0x3777))
    }

    @Test
    fun `DecodedOpenFlags decodes arch-specific bits for AMD64 and AARCH64`() {
        val amd64DirBit = NativeConstants.openFlagsFor(Arch.AMD64).directory.toLong()
        val amd64Decoded = DecodedOpenFlags.decode(amd64DirBit or NativeConstants.O_CLOEXEC.toLong(), Arch.AMD64)
        assertEquals(OpenAccessMode.RDONLY, amd64Decoded.accessMode)
        assertEquals(setOf(OpenFlagBit.DIRECTORY, OpenFlagBit.CLOEXEC), amd64Decoded.flags)
        assertFalse(amd64Decoded.hasUnknownBits)
        assertFalse(amd64Decoded.isWrite)

        val aarch64SameRaw = DecodedOpenFlags.decode(amd64DirBit or NativeConstants.O_CLOEXEC.toLong(), Arch.AARCH64)
        assertEquals(setOf(OpenFlagBit.DIRECT, OpenFlagBit.CLOEXEC), aarch64SameRaw.flags)
        assertFalse(aarch64SameRaw.hasUnknownBits)
    }

    @Test
    fun `DecodedOpenFlags handles multi-bit O_TMPFILE O_SYNC and unknown bits`() {
        val amd64Tmpfile = NativeConstants.openFlagsFor(Arch.AMD64).tmpfile.toLong()
        val tmp = DecodedOpenFlags.decode(amd64Tmpfile or NativeConstants.O_WRONLY.toLong(), Arch.AMD64)
        assertEquals(OpenAccessMode.WRONLY, tmp.accessMode)
        assertEquals(setOf(OpenFlagBit.TMPFILE), tmp.flags)
        assertTrue(tmp.isWrite)
        assertFalse(tmp.hasUnknownBits)

        val oSync = 0x101000L
        val syncDecoded = DecodedOpenFlags.decode(oSync or NativeConstants.O_RDWR.toLong(), Arch.AARCH64)
        assertEquals(OpenAccessMode.RDWR, syncDecoded.accessMode)
        assertEquals(setOf(OpenFlagBit.SYNC), syncDecoded.flags)
        assertFalse(syncDecoded.hasUnknownBits)

        val withUnknown = DecodedOpenFlags.decode(NativeConstants.O_PATH.toLong() or (1L shl 32), Arch.AMD64)
        assertTrue(withUnknown.isPathOnly)
        assertTrue(withUnknown.hasUnknownBits)
        assertEquals(1L shl 32, withUnknown.unknownBits)
        assertFalse(withUnknown.matchesPositiveAllowlist(NativeConstants.O_PATH.toLong(), NativeConstants.O_PATH.toLong() or (1L shl 32)))
        assertTrue(withUnknown.matchesPositiveAllowlist(NativeConstants.O_PATH.toLong(), NativeConstants.O_PATH.toLong()))

        val badMode = DecodedOpenFlags.decode(3L, Arch.AMD64)
        assertEquals(OpenAccessMode.UNKNOWN, badMode.accessMode)
    }

    @Test
    fun `PollReadiness prioritizes fatal errors and distinguishes readable hangup`() {
        val pollin = NativeConstants.POLLIN.toInt()
        val pollout = NativeConstants.POLLOUT.toInt()
        val pollhup = NativeConstants.POLLHUP.toInt()
        val pollerr = NativeConstants.POLLERR.toInt()
        val pollnval = NativeConstants.POLLNVAL.toInt()

        assertEquals(PollReadiness.Idle, PollReadiness.classify(0, pollin))
        assertEquals(PollReadiness.Fatal, PollReadiness.classify(pollerr or pollin, pollin))
        assertEquals(PollReadiness.Fatal, PollReadiness.classify(pollnval, pollout))
        assertEquals(PollReadiness.Ready, PollReadiness.classify(pollhup or pollin, pollin))
        assertEquals(PollReadiness.Hangup, PollReadiness.classify(pollhup, pollin))
        assertEquals(PollReadiness.Hangup, PollReadiness.classify(pollhup or pollout, pollout))
        assertEquals(PollReadiness.Ready, PollReadiness.classify(pollout, pollout))
        assertEquals(PollReadiness.Unexpected, PollReadiness.classify(pollin, pollout))
    }

    @Test
    fun `LandlockAbi classifies unsupported and future v9 safely`() {
        assertEquals(LandlockAbi.Unsupported(NativeConstants.ENOSYS), LandlockAbi.fromProbe(-1, NativeConstants.ENOSYS))
        assertEquals(LandlockAbi.Unsupported(NativeConstants.EOPNOTSUPP), LandlockAbi.fromProbe(0, NativeConstants.EOPNOTSUPP))

        val v1 = assertIs<LandlockAbi.Supported>(LandlockAbi.fromProbe(1, 0))
        assertEquals(LandlockAbi.Supported.AttrTier.V1, v1.attrTier)
        assertFalse(v1.supportsRefer)
        assertFalse(v1.supportsNetwork)

        val v4 = assertIs<LandlockAbi.Supported>(LandlockAbi.fromProbe(4, 0))
        assertEquals(LandlockAbi.Supported.AttrTier.V4, v4.attrTier)
        assertTrue(v4.supportsRefer)
        assertTrue(v4.supportsTruncate)
        assertTrue(v4.supportsNetwork)
        assertFalse(v4.supportsIoctlDev)

        val v9 = assertIs<LandlockAbi.Supported>(LandlockAbi.fromProbe(9, 0))
        assertEquals(LandlockAbi.Supported.AttrTier.V6, v9.attrTier)
        assertTrue(v9.supportsIoctlDev)
        assertTrue(v9.supportsScope)
        assertTrue(v9.supportsTsync)
    }

    @Test
    fun `SocketFamily SocketSemantics DecodedSocketType and enums map cleanly`() {
        assertEquals(SocketFamily.Unix, SocketFamily.fromRaw(NativeConstants.AF_UNIX))
        assertEquals(SocketFamily.Inet6, SocketFamily.fromRaw(NativeConstants.AF_INET6))
        assertEquals(SocketFamily.Unknown(99), SocketFamily.fromRaw(99))

        val decoded =
            DecodedSocketType.decode(
                NativeConstants.SOCK_STREAM or NativeConstants.SOCK_NONBLOCK or NativeConstants.SOCK_CLOEXEC or 0x1000,
            )
        assertEquals(SocketSemantics.Stream, decoded.semantics)
        assertTrue(decoded.nonBlock)
        assertTrue(decoded.cloexec)
        assertEquals(0x1000, decoded.unknownFlagBits)

        assertEquals(NativeConstants.EPOLL_CTL_ADD, EpollCtlOp.ADD.code)
        assertEquals(NativeConstants.SHUT_RDWR, SocketShutdownMode.READ_WRITE.how)
        assertEquals(NativeConstants.F_DUPFD_CLOEXEC, FcntlCommand.DUPFD_CLOEXEC.cmd)
    }

    @Test
    fun `WaitidChildStatus and ErrnoOutcome classify kernel codes`() {
        assertEquals(WaitidChildStatus.NoChange, WaitidChildStatus.fromSiginfo(0, NativeConstants.CLD_EXITED, 0))
        assertEquals(WaitidChildStatus.Exited(42), WaitidChildStatus.fromSiginfo(123, NativeConstants.CLD_EXITED, 42))
        assertEquals(WaitidChildStatus.Killed(9), WaitidChildStatus.fromSiginfo(123, NativeConstants.CLD_KILLED, 9))
        assertEquals(WaitidChildStatus.Dumped(11), WaitidChildStatus.fromSiginfo(123, NativeConstants.CLD_DUMPED, 11))
        assertEquals(WaitidChildStatus.Unknown(99, 7), WaitidChildStatus.fromSiginfo(123, 99, 7))

        assertEquals(ErrnoOutcome.Interrupted, ErrnoOutcome.classify(NativeConstants.EINTR))
        assertEquals(ErrnoOutcome.WouldBlock, ErrnoOutcome.classify(NativeConstants.EAGAIN))
        assertEquals(ErrnoOutcome.PermissionDenied(NativeConstants.EPERM), ErrnoOutcome.classify(NativeConstants.EPERM))
        assertEquals(ErrnoOutcome.NotFound(NativeConstants.ENOENT), ErrnoOutcome.classify(NativeConstants.ENOENT))
        assertEquals(ErrnoOutcome.Unsupported(NativeConstants.ENOSYS), ErrnoOutcome.classify(NativeConstants.ENOSYS))
        assertEquals(ErrnoOutcome.Failed(NativeConstants.EINVAL), ErrnoOutcome.classify(NativeConstants.EINVAL))
    }
}
