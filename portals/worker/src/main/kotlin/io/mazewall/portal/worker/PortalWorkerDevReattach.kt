// @ref: docs/architecture/portals.md
package io.mazewall.portal.worker

import io.mazewall.portal.PortalContainmentPolicy
import io.mazewall.portal.PortalDevReattach
import io.mazewall.portal.PortalIsolationException
import io.mazewall.portal.spi.PortalWorkerArgs
import java.io.PrintStream
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Dev-only inverted reattach listener for IDE debugger attachment under
 * [PortalContainmentPolicy.CrossPlatformDevOnly].
 *
 * Hard-refuses with [PortalIsolationException] whenever `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`
 * and never relaxes `PortalWorkerLaunchSecurity` on managed workers.
 */
internal object PortalWorkerDevReattach {
    private val random = SecureRandom()
    private const val NONCE_BYTES = 16
    private const val MAX_NONCE_LINE_BYTES = 256

    fun parse(
        args: Array<String>,
        env: (String) -> String? = System::getenv,
    ): Path? {
        val raw =
            PortalWorkerArgs.optionalValue(
                args = args,
                flag = PortalWorkerArgs.DEV_REATTACH_SOCKET,
                duplicateMessage = "duplicate ${PortalWorkerArgs.DEV_REATTACH_SOCKET} flag",
                missingMessage = "missing ${PortalWorkerArgs.DEV_REATTACH_SOCKET} path",
            ) ?: return null
        PortalDevReattach.requireAllowed(PortalContainmentPolicy.CrossPlatformDevOnly, env)
        val path = Path.of(raw)
        require(path.isAbsolute) { "${PortalWorkerArgs.DEV_REATTACH_SOCKET} must be an absolute path" }
        return path
    }

    fun generateNonce(): String {
        val bytes = ByteArray(NONCE_BYTES)
        random.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun formatMarker(
        socketPath: Path,
        nonce: String,
    ): String = "${PortalDevReattach.MARKER_PREFIX}$socketPath:$nonce"

    /**
     * Binds [socketPath], emits `MAZEWALL_PORTAL_DEV_REATTACH=<socket>:<nonce>` to [out],
     * accepts one peer connection, and validates the nonce line in constant time.
     */
    fun bindEmitAndAccept(
        socketPath: Path,
        out: PrintStream = System.out,
        env: (String) -> String? = System::getenv,
    ): SocketChannel {
        PortalDevReattach.requireAllowed(PortalContainmentPolicy.CrossPlatformDevOnly, env)
        val nonce = generateNonce()
        Files.deleteIfExists(socketPath)
        ServerSocketChannel.open(StandardProtocolFamily.UNIX).use { server ->
            server.bind(UnixDomainSocketAddress.of(socketPath))
            out.println(formatMarker(socketPath, nonce))
            out.flush()
            val client = server.accept()
            val presented = readNonceLine(client)
            val valid =
                MessageDigest.isEqual(
                    presented.encodeToByteArray(),
                    nonce.encodeToByteArray(),
                )
            if (!valid) {
                client.close()
                throw PortalIsolationException("Invalid dev reattach nonce")
            }
            return client
        }
    }

    private fun readNonceLine(channel: SocketChannel): String {
        val single = ByteBuffer.allocate(1)
        val out = StringBuilder()
        while (out.length < MAX_NONCE_LINE_BYTES) {
            single.clear()
            val count = channel.read(single)
            if (count <= 0) break
            single.flip()
            val ch = single.get().toInt().toChar()
            if (ch == '\n') return out.toString().removeSuffix("\r")
            out.append(ch)
        }
        return out.toString()
    }
}
