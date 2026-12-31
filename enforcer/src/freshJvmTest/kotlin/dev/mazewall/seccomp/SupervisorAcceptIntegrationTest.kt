package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ScopingHandler
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.enforcer.internal.supervisor.SupervisorDescriptorResult
import dev.mazewall.enforcer.internal.supervisor.SupervisorOwnedFd
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

@NeedsFreshJvm
class SupervisorAcceptIntegrationTest : BaseIntegrationTest() {
    companion object {
        @org.junit.jupiter.api.AfterAll @JvmStatic
        fun tearDownAll() {
            dev.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
                .getInstance()
                .stop()
        }
    }

    @Test @EnabledIfLinuxAndSupported
    fun `approved addressless accept continues in the tracee`() = exercise(Peer.NONE)

    @Test @EnabledIfLinuxAndSupported
    fun `approved writable peer output is copied by the kernel`() = exercise(Peer.WRITABLE)

    @Test @EnabledIfLinuxAndSupported
    fun `approved read-only peer output returns EFAULT`() = exercise(Peer.READ_ONLY)

    private enum class Peer { NONE, WRITABLE, READ_ONLY }

    private fun exercise(peer: Peer) {
        val authorized = AtomicInteger()
        val scopingPolicy = createAcceptScopingPolicy(authorized)
        val policy = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .base(
                ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build(),
            ).allowJvmClasspath()
            .allowMmapExec()
            .allow(Syscall.ACCEPT, Syscall.ACCEPT4)
            .build()
        val raw = Executors.newSingleThreadExecutor()
        val readOnly = if (peer == Peer.READ_ONLY) LinuxNative.fileSystem.mmap(0, 4096, MmapProt(1), MmapFlags(0x22), FileDescriptor.ANON, 0).getOrThrow("mmap") else 0L
        try {
            listeningSocket().retireAfter { listener ->
                Socket("127.0.0.1", port(listener)).use { client ->
                    val future = raw.submit<LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>> {
                        runContainedAccept(policy, scopingPolicy, peer, listener, readOnly)
                    }
                    assertAcceptOutcome(peer, future.get(20, TimeUnit.SECONDS), authorized)
                    client.shutdownOutput()
                }
            }
        } finally {
            if (peer == Peer.READ_ONLY) LinuxNative.raw.syscall(Arch.current()[Syscall.MUNMAP].toLong(), NativeArg.LongArg(readOnly), NativeArg.LongArg(4096)).getOrThrow("munmap")
            raw.shutdown()
            assertTrue(raw.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    private fun createAcceptScopingPolicy(authorized: AtomicInteger): StacktraceScopingPolicy =
        object : StacktraceScopingPolicy {
            override val handlers = mapOf<Syscall, ScopingHandler>(
                Syscall.ACCEPT to { _, _, stack -> authorize(stack) },
                Syscall.ACCEPT4 to { _, _, stack -> authorize(stack) },
            )

            private fun authorize(stack: List<StackTraceElement>): Boolean = stack.any { it.className.contains("LegitContext") }.also { if (it) authorized.incrementAndGet() }
        }

    private fun runContainedAccept(
        policy: Policy<*, PolicyState.Uncompiled>,
        scopingPolicy: StacktraceScopingPolicy,
        peer: Peer,
        listener: SupervisorOwnedFd,
        readOnly: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        ContainedExecutors.installOnCurrentThread(policy, scopingPolicy).use { receipt ->
            receipt.requireInstalled()

            class LegitContext {
                fun run() = invokeContainedAccept(peer, listener, readOnly)
            }
            LegitContext().run()
        }

    private fun invokeContainedAccept(
        peer: Peer,
        listener: SupervisorOwnedFd,
        readOnly: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        NativeArena.ofConfined().use { arena ->
            val address = when (peer) {
                Peer.NONE -> ManagedSegment.NULL
                Peer.WRITABLE -> arena.allocate(128L)
                Peer.READ_ONLY -> ManagedSegment.ofAddress(readOnly, 16)
            }
            val length = if (peer == Peer.NONE) ManagedSegment.NULL else arena.allocate(4L).also { it.writeInt(0, if (peer == Peer.WRITABLE) 128 else 16) }
            val accepted = if (peer == Peer.NONE) {
                LinuxNative.raw.syscall(Arch.current()[Syscall.ACCEPT].toLong(), NativeArg.FdArg(listener.handle), NativeArg.MemoryArg(address), NativeArg.MemoryArg(length))
            } else {
                LinuxNative.networking.accept4(listener.handle, address, length, 524288)
            }
            if (peer == Peer.WRITABLE) assertEquals(2, address.readByte(0).toInt() and 255)
            accepted
        }

    private fun assertAcceptOutcome(
        peer: Peer,
        result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        authorized: AtomicInteger,
    ) {
        val observed = SupervisorDescriptorResult.from(result, LinuxNative)
        if (peer == Peer.READ_ONLY) {
            assertEquals(14, assertInstanceOf(SupervisorDescriptorResult.Denied::class.java, observed).errno)
        } else {
            assertInstanceOf(SupervisorDescriptorResult.Opened::class.java, observed).descriptor.retire()
        }
        assertTrue(authorized.get() > 0, "JVM policy must authorize the request before helper execution")
    }

    private fun listeningSocket(): SupervisorOwnedFd {
        val listener = assertInstanceOf(SupervisorDescriptorResult.Opened::class.java, SupervisorDescriptorResult.from(LinuxNative.networking.socket(2, 1 or 524288, 0), LinuxNative)).descriptor
        NativeArena.ofConfined().use { arena ->
            val address = arena.allocate(16L)
            ManagedSegment.copy(byteArrayOf(2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0), 0, address, 0, 16)
            LinuxNative.networking.bind(listener.handle, address, 16).getOrThrow("bind")
            LinuxNative.networking.listen(listener.handle, 1).getOrThrow("listen")
        }
        return listener
    }

    private fun port(listener: SupervisorOwnedFd): Int =
        NativeArena.ofConfined().use { arena ->
        val address = arena.allocate(16L)
        val length = arena.allocate(4L).also { it.writeInt(0, 16) }
        LinuxNative.raw.syscall(Arch.current()[Syscall.GETSOCKNAME].toLong(), NativeArg.FdArg(listener.handle), NativeArg.MemoryArg(address), NativeArg.MemoryArg(length)).getOrThrow("getsockname")
        ((address.readByte(2).toInt() and 255) shl 8) or (address.readByte(3).toInt() and 255)
    }
}
