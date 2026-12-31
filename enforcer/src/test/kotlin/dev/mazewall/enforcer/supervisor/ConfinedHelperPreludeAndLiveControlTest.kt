package dev.mazewall.ffi.networking

import dev.mazewall.enforcer.api.MockProcess
import dev.mazewall.enforcer.internal.supervisor.ConfinedBinding
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperControl
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.ControlTag
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.Frame
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperRejection
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperTestData
import dev.mazewall.enforcer.internal.supervisor.ConfinedRejectReason
import dev.mazewall.enforcer.internal.supervisor.PoolProvisioning
import dev.mazewall.enforcer.internal.supervisor.ProcessIdentity
import dev.mazewall.enforcer.internal.supervisor.SocketHelper
import dev.mazewall.enforcer.internal.supervisor.SocketHelperPool
import dev.mazewall.enforcer.internal.supervisor.SocketHelperProcess
import dev.mazewall.enforcer.internal.supervisor.SocketHelperResult
import dev.mazewall.enforcer.internal.supervisor.SocketOperation
import dev.mazewall.enforcer.internal.supervisor.StopReason
import dev.mazewall.enforcer.internal.supervisor.SupervisorOwnedFd
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import dev.mazewall.ffi.enforcer.networking.helperValue
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeByte
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.seccomp.daemon.PreludeOutcome
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.EOFException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.HexFormat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class ConfinedHelperPreludeAndLiveControlTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `parent connect retries only transient backlog failures within its unchanged cap`() {
        for (errno in listOf(4, 11)) {
            ConfinedHelperChannelTest.Fixture(85100 + errno.toLong()).use { f ->
                var connects = 0
                f.native.networking.onConnect = { socket, _, _ ->
                    kotlin.test.assertSame(f.socket, socket)
                    connects++
                    LinuxNative.SyscallResult.Error(errno, -1L)
                }
                f.native.onPoll = { _, count, timeout ->
                    assertEquals(0L, count, "Backlog retry must not poll disconnected socket readiness")
                    assertTrue(timeout in 1..25)
                    f.now += timeout * 1_000_000L
                    LinuxNative.SyscallResult.Success(0L)
                }
                assertFailsWith<TimeoutException> { f.channel.connect("/unused/control.sock", ConfinedDeadline(1_075_000_000)) }
                assertEquals(3, connects)
                assertEquals(1_075_000_000, f.now)
                assertTrue(f.socket.isLiveForIo(), "The acquiring session still owns failed connection cleanup")
                assertFails { f.channel.connect("/unused/control.sock", ConfinedDeadline(2_000_000_000)) }
                assertEquals(3, connects)
            }
        }
    }

    @Test
    fun `parent connect preserves permission failure at expiry and refuses cancelled or invalid input`() {
        for (errno in listOf(1, 13)) {
            ConfinedHelperChannelTest.Fixture(85200 + errno.toLong()).use { f ->
                var connects = 0
                f.native.networking.onConnect = { _, _, _ ->
                    connects++
                    f.now = 2_000_000_001
                    LinuxNative.SyscallResult.Error(errno, -1L)
                }
                val failure = assertFailsWith<ConfinedHelperRejection> { f.channel.connect("/unused/control.sock", ConfinedDeadline(2_000_000_000)) }
                assertEquals(ConfinedRejectReason.Permission, failure.reason)
                assertEquals(errno, failure.errno)
                assertEquals(1, connects)
                assertTrue(f.socket.isLiveForIo())
            }
        }
        for (path in listOf("", "/bad\u0000suffix", "/" + "é".repeat(54))) {
            ConfinedHelperChannelTest.Fixture(85300).use { f ->
                f.native.networking.onConnect = { _, _, _ -> error("Invalid path reached native connect") }
                assertFailsWith<IllegalArgumentException> { f.channel.connect(path, ConfinedDeadline(2_000_000_000)) }
            }
        }
        ConfinedHelperChannelTest.Fixture(85301).use { f ->
            f.cancelled = true
            f.native.networking.onConnect = { _, _, _ -> error("Cancelled connect reached native code") }
            assertFailsWith<java.util.concurrent.CancellationException> { f.channel.connect("/unused/control.sock", ConfinedDeadline(2_000_000_000)) }
        }
    }

    @Test
    fun `parent bounded connect reaches actual unix endpoint with its original owned socket`() {
        val native = LinuxNative.snapshot()
        val path = directory.resolve("bounded.sock")
        java.nio.channels.ServerSocketChannel.open(java.net.StandardProtocolFamily.UNIX).use { server ->
            server.bind(java.net.UnixDomainSocketAddress.of(path))
            val socket = native.networking.socket(1, 1 or 0x80000 or 0x800, 0).getFdOrThrow("bounded connection", FileDescriptorRole.UnixSocket)
            SupervisorOwnedFd(socket, native.fileSystem).retireAfter {
                val channel = ConfinedHelperChannel(native, socket, { false }, { true })
                val deadline = ConfinedDeadline.mint(native) { 1_000_000_000 }
                channel.connect(path.toString(), deadline)
                assertTrue(native.raw.fcntl(socket, 3, 0).helperValue("connection flags") and 0x800 != 0L)
                channel.send(byteArrayOf(0xe4.toByte()), deadline)
                server.accept().use { peer ->
                    val byte = java.nio.ByteBuffer.allocate(1)
                    assertEquals(1, peer.read(byte))
                    assertEquals(0xe4.toByte(), byte.array().single())
                }
            }
        }
    }

    private class ControlFixture : AutoCloseable {
        val wire = ConfinedHelperChannelTest.Fixture(81210)
        private val real = LinuxNative.snapshot()
        private val pid = Pid(ProcessHandle.current().pid().toInt())
        val bootstrap = HelperSecurityObservation().observeAncestry(pid, real.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap)
        val childIdentity = ProcessIdentity(Pid(7001), 91)
        val binding = ConfinedHelperTestData.manifest().binding.let { it.copy(owner = it.owner.copy(ownerPid = pid, ownerStartTicks = bootstrap.identity.startTimeTicks)) }
        var peerPid = pid.value
        var creates = 0
        var reaps = 0
        var failReap = false
        val pool = SocketHelperPool(PoolProvisioning.PrestartedConfined) {
            creates++
            object : SocketHelper {
                override val confinedIdentity = childIdentity

                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("Legacy work")

                override fun retire() {
                    reaps++
                    if (failReap) throw IOException("controlled reap failure")
                }
            }
        }

        init {
            wire.native.process.tid = real.process.gettid()
            val clock = requireNotNull(wire.native.onSyscall)
            val fields = bootstrap.ancestry.canonical
                .lineSequence()
                .filter { it.isNotEmpty() }
                .associate { it.substringBefore('=') to it.substringAfter('=') }
            val uid = fields
                .getValue("uid")
                .split(',')[1]
                .toLong()
                .toInt()
            val gid = fields
                .getValue("gid")
                .split(',')[1]
                .toLong()
                .toInt()
            wire.native.onSyscall = { nr, a, b, c, d, e, f ->
                when (nr) {
                    Arch.current()[Syscall.RECVFROM].toLong() -> {
                        assertEquals(0x42L, d.asLong)
                        (b as NativeArg.MemoryArg).value.writeByte(0, wire.incoming.first())
                        LinuxNative.SyscallResult.Success(1L)
                    }
                    Arch.current()[Syscall.GETSOCKOPT].toLong() -> {
                        val data = (d as NativeArg.MemoryArg).value
                        data.writeInt(0, peerPid)
                        data.writeInt(4, uid)
                        data.writeInt(8, gid)
                        (e as NativeArg.MemoryArg).value.writeInt(0, 12)
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    else -> clock(nr, a, b, c, d, e, f)
                }
            }
            pool.prewarm()
        }

        fun control(observations: HelperSecurityObservation = HelperSecurityObservation()) =
            ConfinedHelperControl(pool, SocketHelperProcess.ConfinedStartup(bootstrap, bootstrap), wire.native, observations)

        fun retire(
            binding: ConfinedBinding = this.binding,
            deadline: ConfinedDeadline = ConfinedDeadline(4_000_000_000),
        ) {
            wire.input(byteArrayOf(0xe4.toByte()) + ConfinedHelperProtocol.encode(Frame.Control(ControlTag.Retire, binding, deadline)))
        }

        override fun close() {
            failReap = false
            try {
                pool.retire()
            } finally {
                wire.close()
            }
        }
    }

    @Test
    fun `authenticated prebinding retirement retries the same spent child and repeats exact receipt`() {
        ControlFixture().use { f ->
            val control = f.control()
            f.failReap = true
            f.retire()
            assertFailsWith<IOException> { control.handle(f.wire.socket, Deadline.afterMillis(5000)) }
            assertEquals(0, f.wire.outgoing.size())
            assertEquals(1, f.creates)
            assertEquals(1, f.reaps)
            f.failReap = false
            val deadline = ConfinedDeadline(4_500_000_000)
            f.retire(deadline = deadline)
            assertEquals(PreludeOutcome.Handled, control.handle(f.wire.socket, Deadline.afterMillis(5000)))
            val expected = ConfinedHelperProtocol.encode(Frame.Retired(f.binding, StopReason.Normal, f.childIdentity.pid, f.childIdentity.startTimeTicks, deadline))
            assertContentEquals(expected, f.wire.outgoing.toByteArray())
            f.retire(deadline = deadline)
            assertEquals(PreludeOutcome.Handled, control.handle(f.wire.socket, Deadline.afterMillis(5000)))
            assertContentEquals(expected + expected, f.wire.outgoing.toByteArray())
            assertEquals(1, f.creates)
            assertEquals(2, f.reaps)
            assertTrue(f.wire.socket.isLiveForIo(), "Accepted socket remains with the engine")
            assertFails { f.pool.prewarm() }
        }
    }

    @Test
    fun `retirement cannot overwrite the retained binding after physical reap`() {
        ControlFixture().use { f ->
            val control = f.control()
            f.retire()
            assertEquals(PreludeOutcome.Handled, control.handle(f.wire.socket, Deadline.afterMillis(5000)))
            val receipt = f.wire.outgoing.toByteArray()
            f.retire(f.binding.copy(owner = f.binding.owner.copy(domainGeneration = f.binding.owner.domainGeneration + 1)))
            assertFails { control.handle(f.wire.socket, Deadline.afterMillis(5000)) }
            assertContentEquals(receipt, f.wire.outgoing.toByteArray())
            f.retire()
            assertEquals(PreludeOutcome.Handled, control.handle(f.wire.socket, Deadline.afterMillis(5000)))
            assertContentEquals(receipt + receipt, f.wire.outgoing.toByteArray())
            assertEquals(1, f.reaps)
        }
    }

    @Test
    fun `control authenticates actual parent and time domain before parsing foreign deadlines`() {
        for (deniedObservation in listOf(false, true)) {
            ControlFixture().use { f ->
                val denied = java.nio.file.AccessDeniedException("controlled namespace")
                val control = if (deniedObservation) f.control(HelperSecurityObservation(namespaceKey = { throw denied })) else f.control()
                if (!deniedObservation) f.peerPid++
                f.retire()
                val failure = assertFails { control.handle(f.wire.socket, Deadline.afterMillis(5000)) }
                if (deniedObservation) {
                    val rejection = assertIs<ConfinedHelperRejection>(failure)
                    assertEquals(ConfinedRejectReason.Permission, rejection.reason)
                    assertEquals(13, rejection.errno)
                }
                assertTrue(f.wire.requested.isEmpty())
                assertEquals(0, f.wire.outgoing.size())
                assertEquals(0, f.reaps)
            }
        }
    }

    @Test
    fun `ready setup admits an authenticated live listener prelude`() {
        ConfinedHelperControlTest.RelayFixture(directory).use { fixture ->
            val setup = fixture.connect()
            val deadline = ConfinedDeadline.mint(fixture.native) { 5_000_000_000 }
            fixture.setup(setup, deadline)
            fixture.connect().use { live ->
                live.parent.send(livePrelude(fixture.manifest.binding, 3), deadline)
                assertIs<PreludeOutcome.LiveListener>(live.loopEnded.get(2, TimeUnit.SECONDS))
            }
            fixture.connect().use { replay ->
                replay.parent.send(livePrelude(fixture.manifest.binding, 3), deadline)
                val failure = assertFailsWith<java.util.concurrent.ExecutionException> { replay.loopEnded.get(2, TimeUnit.SECONDS) }
                assertEquals("Live listener attempt is spent", failure.cause?.message)
            }
            fixture.connect().use { wrong ->
                val foreign = fixture.manifest.binding.copy(manifestDigest = "0".repeat(64))
                wrong.parent.send(livePrelude(foreign, 4), deadline)
                val failure = assertFailsWith<java.util.concurrent.ExecutionException> { wrong.loopEnded.get(2, TimeUnit.SECONDS) }
                assertEquals("Live setup is not active", failure.cause?.message)
            }
        }
    }

    @Test
    fun `live admission revocation and overlap refuse an in flight finish`() {
        ConfinedHelperControlTest.RelayFixture(directory).use { fixture ->
            val setup = fixture.connect()
            val deadline = ConfinedDeadline.mint(fixture.native) { 5_000_000_000 }
            fixture.setup(setup, deadline)
            for (overlap in listOf(false, true)) {
                fixture.connect(holdClose = true).use { live ->
                    live.parent.send(livePrelude(fixture.manifest.binding, if (overlap) 12 else 11), deadline)
                    val accepted = assertIs<PreludeOutcome.LiveListener>(live.loopEnded.get(2, TimeUnit.SECONDS))
                    val admission = assertIs<ConfinedHelperControl.LiveAdmission>(accepted.admission)
                    admission.attach(live.accepted)
                    val serial = checkNotNull(admission.begin(live.accepted))
                    if (overlap) {
                        assertEquals(null, admission.begin(live.accepted))
                    } else {
                        admission.retire()
                    }
                    val finished: Any = admission.finish(serial, true)
                    assertEquals(false, finished)
                }
            }
        }
    }

    @Test
    fun `live listener is refused while setup is not ready`() {
        ConfinedHelperControlTest.RelayFixture(directory).use { fixture ->
            val setup = fixture.connect()
            val deadline = ConfinedDeadline.mint(fixture.native) { 5_000_000_000 }
            setup.start(Frame.Setup(fixture.manifest, deadline))
            assertIs<Frame.Setup>(fixture.helper.receiveFrame(deadline).frame)
            fixture.connect().use { live ->
                live.parent.send(livePrelude(fixture.manifest.binding, 1), deadline)
                val failure = assertFailsWith<java.util.concurrent.ExecutionException> { live.loopEnded.get(2, TimeUnit.SECONDS) }
                assertEquals("Live setup is not active", failure.cause?.message)
            }
        }
    }

    @Test
    fun `live listener is refused while setup is sealing and accepted once sealed`() {
        val enteredSeal = java.util.concurrent.CountDownLatch(1)
        val allowSealFinish = java.util.concurrent.CountDownLatch(1)
        val sealed =
            java.util.concurrent.atomic
                .AtomicBoolean(false)
        val observingSealed =
            dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation(
                readBounded = { path, limit ->
                    val raw =
                        java.nio.file.Files
                            .newInputStream(path)
                            .use { it.readNBytes(limit + 1) }
                    if (sealed.get() && path.fileName.toString() == "status") {
                        raw
                            .toString(Charsets.UTF_8)
                            .replace(Regex("""(?m)^NoNewPrivs:\s*\d+$"""), "NoNewPrivs:\t1")
                            .replace(Regex("""(?m)^Seccomp:\s*\d+$"""), "Seccomp:\t2")
                            .replace(Regex("""(?m)^Seccomp_filters:\s*(\d+)$""")) { m ->
                                "Seccomp_filters:\t${m.groupValues[1].toInt() + 1}"
                            }.toByteArray(Charsets.UTF_8)
                    } else {
                        raw
                    }
                },
            )
        ConfinedHelperControlTest
            .RelayFixture(
                directory,
                sharedObservations = observingSealed,
                onSealed = {
                    enteredSeal.countDown()
                    assertTrue(allowSealFinish.await(5, TimeUnit.SECONDS))
                    sealed.set(true)
                },
            ).use { fixture ->
            val setup = fixture.connect()
            val deadline = ConfinedDeadline.mint(fixture.native) { 5_000_000_000 }
            val setupFuture =
                java.util.concurrent.CompletableFuture.runAsync {
                    fixture.setup(setup, deadline)
                }
            assertTrue(enteredSeal.await(5, TimeUnit.SECONDS))
            fixture.connect().use { duringSeal ->
                duringSeal.parent.send(livePrelude(fixture.manifest.binding, 21), deadline)
                val failure = assertFailsWith<java.util.concurrent.ExecutionException> { duringSeal.loopEnded.get(2, TimeUnit.SECONDS) }
                assertEquals("Live setup is not active", failure.cause?.message)
            }
            allowSealFinish.countDown()
            setupFuture.get(5, TimeUnit.SECONDS)
            fixture.connect().use { afterSeal ->
                afterSeal.parent.send(livePrelude(fixture.manifest.binding, 22), deadline)
                assertIs<PreludeOutcome.LiveListener>(afterSeal.loopEnded.get(2, TimeUnit.SECONDS))
            }
        }
    }

    @Test
    fun `live listener attempts remain spent until setup ends`() {
        ConfinedHelperControlTest.RelayFixture(directory).use { fixture ->
            val setup = fixture.connect()
            fixture.setup(setup, ConfinedDeadline.mint(fixture.native) { 5_000_000_000 })
            for (serial in 1L..201L) {
                val deadline = ConfinedDeadline.mint(fixture.native) { 5_000_000_000 }
                fixture.connect().use { live ->
                    live.parent.send(livePrelude(fixture.manifest.binding, serial), deadline)
                    if (serial <= 200) {
                        assertIs<PreludeOutcome.LiveListener>(live.loopEnded.get(2, TimeUnit.SECONDS))
                    } else {
                        val failure = assertFailsWith<java.util.concurrent.ExecutionException> { live.loopEnded.get(2, TimeUnit.SECONDS) }
                        assertEquals("Live listener attempts exhausted", failure.cause?.message)
                    }
                }
            }
        }
    }

    @Test
    fun `retirement revokes a reserved live listener before helper reap`() {
        ConfinedHelperControlTest.RelayFixture(directory).use { fixture ->
            val setup = fixture.connect()
            val deadline = ConfinedDeadline.mint(fixture.native) { 5_000_000_000 }
            fixture.setup(setup, deadline)
            val live = fixture.connect(holdClose = true)
            live.parent.send(livePrelude(fixture.manifest.binding, 1), deadline)
            val result = assertIs<PreludeOutcome.LiveListener>(live.loopEnded.get(2, TimeUnit.SECONDS))
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            fixture.beforeReap = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            try {
                setup.parent.sendFrame(Frame.Control(ControlTag.Retire, fixture.manifest.binding, deadline))
                check(entered.await(5, TimeUnit.SECONDS))
                val admission = assertIs<ConfinedHelperControl.LiveAdmission>(result.admission)
                assertFailsWith<IllegalStateException> { admission.attach(live.accepted) }
            } finally {
                release.countDown()
                live.closeAllowed.countDown()
            }
            assertIs<Frame.Retired>(setup.parent.receiveFrame(deadline).frame)
        }
    }

    private fun livePrelude(
        binding: ConfinedBinding,
        serial: Long,
    ): ByteArray {
        val owner = binding.owner
        return java.nio.ByteBuffer
            .allocate(1 + 4 + 4 + 8 + 8 + 32 * 3 + 4 + 8 * 3)
            .put(0xe5.toByte())
            .putInt(1)
            .putInt(owner.ownerPid.value)
            .putLong(owner.ownerStartTicks)
            .putLong(owner.domainGeneration)
            .put(HexFormat.of().parseHex(owner.resourceGeneration))
            .put(HexFormat.of().parseHex(owner.policyDigest))
            .put(HexFormat.of().parseHex(binding.manifestDigest))
            .putInt(owner.ownerPid.value)
            .putLong(1)
            .putLong(2)
            .putLong(serial)
            .array()
    }

    @Test
    fun `control leaves legacy descriptor traffic queued and rejects unknown markers`() {
        for (marker in listOf(0, 1, 255)) {
            ControlFixture().use { f ->
                f.wire.input(marker)
                val control = f.control()
                if (marker == 0) {
                    assertEquals(PreludeOutcome.LegacyListener, control.handle(f.wire.socket, Deadline.afterMillis(5000)))
                } else {
                    assertFails { control.handle(f.wire.socket, Deadline.afterMillis(5000)) }
                }
                assertEquals(listOf(marker.toByte()), f.wire.incoming.toList())
                assertTrue(f.wire.requested.isEmpty())
                assertEquals(0, f.reaps)
            }
        }
    }

    @Test
    fun `complete final frame remains readable after peer shutdown`() {
        val native = LinuxNative.snapshot()
        NativeArena.ofConfined().use { arena ->
            val pair = native.networking.socketpair(1, 1 or 0x80000, 0, arena.allocate(8))
            val receiver = pair.getFdOrThrow("final frame receiver", FileDescriptorRole.UnixSocket)
            SupervisorOwnedFd(receiver, native.fileSystem).retireAfter {
                val sender = pair.getFdOrThrow("final frame sender", FileDescriptorRole.UnixSocket)
                val deadline = ConfinedDeadline.mint(native) { 1_000_000_000 }
                val frame = Frame.Retired(ConfinedHelperTestData.manifest().binding, StopReason.Normal, Pid(1234), 19, deadline)
                SupervisorOwnedFd(sender, native.fileSystem).retireAfter {
                    ConfinedHelperChannel(native, sender, { false }, { true }).sendFrame(frame)
                }
                val channel = ConfinedHelperChannel(native, receiver, { false }, { true })
                assertEquals(frame, channel.receiveFrame(deadline).frame)
                assertFailsWith<IOException> { channel.pollFrame(deadline) }
            }
        }
    }

    @Test
    fun `real socket peek preserves the queued SCM receipt and original owner`() {
        val native = LinuxNative.snapshot()
        NativeArena.ofConfined().use { arena ->
            val pair = native.networking.socketpair(1, 1 or 0x80000, 0, arena.allocate(8))
            val receiver = pair.getFdOrThrow("prelude socketpair receiver", FileDescriptorRole.UnixSocket)
            SupervisorOwnedFd(receiver, native.fileSystem).retireAfter {
                val sender = pair.getFdOrThrow("prelude socketpair sender", FileDescriptorRole.UnixSocket)
                SupervisorOwnedFd(sender, native.fileSystem).retireAfter {
                    val source = native.networking.socket(1, 1 or 0x80000, 0).getFdOrThrow("prelude transferred socket", FileDescriptorRole.UnixSocket)
                    SupervisorOwnedFd(source, native.fileSystem).retireAfter { owner ->
                        val read = ConfinedHelperChannel(native, receiver, { false }, { true })
                        val write = ConfinedHelperChannel(native, sender, { false }, { true })
                        val deadline = ConfinedDeadline.mint(native) { 1_000_000_000 }
                        write.sendDescriptor(owner, deadline)
                        repeat(3) { assertEquals(0, read.peekByte(deadline)) }
                        assertTrue(source.isLiveForIo())
                        val key = Files.readAttributes(Path.of("/proc/self/fd/${source.value}"), "unix:fileKey").getValue("fileKey")
                        read.receiveDescriptor(deadline).retireAfter { received ->
                            assertTrue(received.handle.value != source.value)
                            assertEquals(key, Files.readAttributes(Path.of("/proc/self/fd/${received.handle.value}"), "unix:fileKey").getValue("fileKey"))
                        }
                        assertTrue(source.isLiveForIo())
                    }
                }
            }
        }
    }

    @Test
    fun `prelude sniff leaves legacy descriptor byte queued without ancillary adoption`() {
        for (byte in listOf(0, 0xe4)) {
            ConfinedHelperChannelTest.Fixture().use { wire ->
                wire.input(byte)
                val clock = requireNotNull(wire.native.onSyscall)
                var peeks = 0
                wire.native.onSyscall = { nr, fd, buffer, count, flags, address, length ->
                    if (nr == Arch.current()[Syscall.RECVFROM].toLong()) {
                        assertEquals(wire.socket.value.toLong(), fd.asLong)
                        assertEquals(1L, count.asLong)
                        assertEquals(0x42L, flags.asLong)
                        assertEquals(0L, address.asLong)
                        assertEquals(0L, length.asLong)
                        (buffer as NativeArg.MemoryArg).value.writeByte(0, wire.incoming.first())
                        peeks++
                        LinuxNative.SyscallResult.Success(1L)
                    } else {
                        clock(nr, fd, buffer, count, flags, address, length)
                    }
                }
                assertEquals(byte, wire.channel.peekByte(ConfinedDeadline(2_000_000_000)))
                assertEquals(1, peeks)
                assertEquals(listOf(byte.toByte()), wire.incoming.toList())
                assertTrue(wire.requested.isEmpty() && wire.closed.isEmpty())
            }
        }
    }

    @Test
    fun `stalled prelude sniff expires unchanged local cap before any descriptor receive`() {
        for (errno in listOf(4, 11)) {
            ConfinedHelperChannelTest.Fixture().use { wire ->
                val clock = requireNotNull(wire.native.onSyscall)
                wire.native.onSyscall = { nr, a, b, c, d, e, f ->
                    if (nr == Arch.current()[Syscall.RECVFROM].toLong()) LinuxNative.SyscallResult.Error(errno, -1L) else clock(nr, a, b, c, d, e, f)
                }
                assertFailsWith<TimeoutException> { wire.channel.peekByte(ConfinedDeadline(1_075_000_000)) }
                assertTrue(wire.now <= 1_100_000_000)
                assertTrue(wire.requested.isEmpty() && wire.closed.isEmpty())
            }
        }
    }

    @Test
    fun `prelude EOF and permission errors remain terminal without listener receive`() {
        for (errno in listOf(0, 1, 13)) {
            ConfinedHelperChannelTest.Fixture().use { wire ->
                val clock = requireNotNull(wire.native.onSyscall)
                wire.native.onSyscall = { nr, a, b, c, d, e, f ->
                    if (nr != Arch.current()[Syscall.RECVFROM].toLong()) {
                        clock(nr, a, b, c, d, e, f)
                    } else if (errno == 0) {
                        LinuxNative.SyscallResult.Success(0L)
                    } else {
                        LinuxNative.SyscallResult.Error(errno, -1L)
                    }
                }
                if (errno == 0) {
                    assertFailsWith<EOFException> { wire.channel.peekByte(ConfinedDeadline(2_000_000_000)) }
                } else {
                    val failure = assertFailsWith<ConfinedHelperRejection> { wire.channel.peekByte(ConfinedDeadline(2_000_000_000)) }
                    assertEquals(ConfinedRejectReason.Permission, failure.reason)
                    assertEquals(errno, failure.errno)
                }
                assertTrue(wire.requested.isEmpty() && wire.closed.isEmpty())
                assertFailsWith<IllegalStateException> { wire.channel.receive(1, ConfinedDeadline(2_000_000_000)) }
            }
        }
    }
}
