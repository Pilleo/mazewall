package dev.mazewall.enforcer.api

import org.jetbrains.annotations.ApiStatus
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/**
 * Full-duplex host endpoint for a pre-connected `AF_UNIX` `SOCK_STREAM` channel inherited by a
 * [MazewallProcess] child at descriptor [ProcessNetworkPolicy.PreConnectedProxy.CHILD_FD] (`3`).
 *
 * Host stream I/O uses non-blocking `epoll` readiness and never pins Java Virtual Thread carriers.
 * Closing [outputStream] performs a half-close (`shutdown(SHUT_WR)`) so the child observes EOF while
 * [inputStream] remains open to drain remaining responses.
 */
@ApiStatus.Experimental
@MazewallExperimental
public interface SubprocessChannel : AutoCloseable {
    /** Stream reading bytes written by the child to FD `3`. */
    public val inputStream: InputStream

    /** Stream writing bytes readable by the child from FD `3`. */
    public val outputStream: OutputStream

    /** Half-closes the host write side (`shutdown(SHUT_WR)`) without closing [inputStream]. */
    @Throws(IOException::class)
    public fun shutdownOutput()

    /** Closes the host socket descriptor and unparks any blocked stream readers or writers. */
    @Throws(IOException::class)
    override fun close()
}
