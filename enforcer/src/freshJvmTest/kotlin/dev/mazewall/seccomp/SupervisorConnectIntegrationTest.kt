package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ScopingHandler
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import java.net.*
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.*

@NeedsFreshJvm
class SupervisorConnectIntegrationTest : BaseIntegrationTest() {
    @Test
    @EnabledIfLinuxAndSupported
    fun `supervised connect retains original bound TCP and UDP sockets and options`() {
        val observed = AtomicInteger()
        val scope = object : StacktraceScopingPolicy {
            override val handlers = mapOf<Syscall, ScopingHandler>(
                Syscall.CONNECT to { _, _, _ ->
                observed.incrementAndGet()
                true
            },
            )
        }
        try {
            Executors.newSingleThreadExecutor().use { raw ->
                val policy = ProcessPolicyBuilder
                    .denyList()
                    .denyExecutableMappings()
                    .allowMmapExec()
                    .build()
                ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { server ->
                    server.soTimeout = 10000
                    Socket().use { socket ->
                        socket.bind(InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
                        socket.tcpNoDelay = true
                        val port = socket.localPort
                        val connected = raw.submit<Boolean> {
                            ContainedExecutors.installOnCurrentThread(policy, scope).use { receipt ->
                            receipt.requireInstalled()
                            socket.connect(InetSocketAddress("127.0.0.1", server.localPort), 10000)
                            socket.getOutputStream().write(61)
                            socket.tcpNoDelay
                            }
                        }
                        server.accept().use { peer ->
                            peer.soTimeout = 10000
                            assertEquals(port, peer.port)
                            assertEquals(61, peer.getInputStream().read())
                        }
                        assertTrue(connected.get(15, TimeUnit.SECONDS))
                    }
                }
                DatagramSocket(0, InetAddress.getLoopbackAddress()).use { receiver ->
                    receiver.soTimeout = 10000
                    DatagramSocket(0, InetAddress.getLoopbackAddress()).use { sender ->
                        val port = sender.localPort
                        raw
                            .submit {
                            ContainedExecutors.installOnCurrentThread(policy, scope).use { receipt ->
                            receipt.requireInstalled()
                            sender.connect(InetSocketAddress("127.0.0.1", receiver.localPort))
                            sender.send(DatagramPacket(byteArrayOf(62), 1))
                            }
                        }.get(15, TimeUnit.SECONDS)
                        val packet = DatagramPacket(ByteArray(1), 1)
                        receiver.receive(packet)
                        assertEquals(port, packet.port)
                        assertEquals(62, packet.data[0].toInt())
                    }
                }
                assertTrue(observed.get() >= 2, "both socket types must traverse USER_NOTIF authorization")
            }
        } finally {
            SupervisorDaemonManager.getInstance().stop()
        }
    }
}
