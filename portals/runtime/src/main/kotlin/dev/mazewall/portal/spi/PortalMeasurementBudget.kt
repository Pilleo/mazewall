package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.io.InputStream
import java.nio.channels.Channels
import java.nio.channels.FileChannel
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption

/** Cooperative work bounds; blocking operations additionally belong to a physical capture task. */
@MazewallInternal
public class PortalMeasurementBudget(
    private val deadline: Deadline? = null,
    private val active: () -> Boolean = { true },
) {
    private var bytes = 0L
    private var entries = 0

    public fun check() {
        check(active() && !Thread.currentThread().isInterrupted) { "portal generation capture cancelled" }
        check(deadline == null || deadline.remainingMillis() > 0) { "portal generation capture deadline expired" }
    }

    public fun entry() {
        check()
        require(++entries <= MAX_ENTRIES) { "portal generation enumeration exceeds $MAX_ENTRIES entries" }
    }

    public fun read(
        input: InputStream,
        buffer: ByteArray,
    ): Int {
        check()
        val count = input.read(buffer)
        check()
        if (count > 0) bytes += count
        require(bytes <= MAX_BYTES) { "portal generation measurement exceeds $MAX_BYTES bytes" }
        return count
    }

    public fun <T> file(
        path: Path,
        action: (InputStream) -> T,
    ): T {
        check()
        // Platform capture-thread interruption closes an in-flight FileChannel read.
        return FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
            Channels.newInputStream(channel).use(action)
        }
    }

    @MazewallInternal
    public companion object {
        public const val MAX_ENTRIES: Int = 16384
        public const val MAX_BYTES: Long = 512L * 1024 * 1024
        public const val MAX_CLASSPATH_ENTRIES: Int = 256
        public const val MAX_CLASSPATH_CHARS: Int = 1024 * 1024
        public const val MAX_DEPTH: Int = 16
    }
}
