package loopback.sample

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalHandle
import dev.mazewall.portal.PortalProtocolViolation
import dev.mazewall.portal.PortalTypeAdapter
import java.io.FileNotFoundException
import java.io.IOException
import java.text.ParseException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

interface LoopbackEchoContract {
    fun greet(name: String): String
}

class LoopbackEchoImpl : LoopbackEchoContract {
    override fun greet(name: String): String = "hello, $name"
}

public class LoopbackGuardedValue private constructor(
    public val tag: String,
) {
    override fun equals(other: Any?): Boolean = other is LoopbackGuardedValue && tag == other.tag

    override fun hashCode(): Int = tag.hashCode()

    override fun toString(): String = "LoopbackGuardedValue($tag)"

    public companion object {
        public fun of(tag: String): LoopbackGuardedValue = LoopbackGuardedValue(tag)
    }
}

@OptIn(MazewallExperimental::class)
public class LoopbackGuardedValueAdapter : PortalTypeAdapter<LoopbackGuardedValue, String> {
    override val id: String = "loopback-guarded-v1"
    override val externalType: Class<LoopbackGuardedValue> = LoopbackGuardedValue::class.java
    override val wireType: Class<String> = String::class.java

    override fun toWire(value: LoopbackGuardedValue): String = value.tag

    override fun fromWire(wire: String): LoopbackGuardedValue {
        if (wire == "VIOLATION") {
            PortalProtocolViolation.report("loopback adapter detected protocol violation")
        }
        if (wire == "VIOLATION_AND_THROW") {
            PortalProtocolViolation.report("loopback adapter detected protocol violation before throw")
            throw IllegalArgumentException("bad wire value")
        }
        if (wire == "HOST_FAILURE") {
            throw IllegalArgumentException("ordinary host validation failure")
        }
        return LoopbackGuardedValue.of(wire)
    }
}

@OptIn(MazewallExperimental::class)
public interface LoopbackFidelityContract {
    @Throws(ParseException::class)
    fun parse(input: String): String

    @Throws(IOException::class, FileNotFoundException::class)
    fun readFile(mode: String): String

    fun readGrant(fd: Capability.ReadFd): String

    fun measureBlob(blob: PortalBlob): Long

    fun produceBlob(size: Int): PortalBlob

    fun transformBlob(input: PortalBlob): PortalBlob

    fun checkValue(mode: String): LoopbackGuardedValue
}

@OptIn(MazewallExperimental::class)
public class LoopbackFidelityImpl : LoopbackFidelityContract {
    @Throws(ParseException::class)
    override fun parse(input: String): String {
        if (input == "undeclared") {
            throw IllegalStateException("undeclared boom")
        }
        throw ParseException("bad token: $input", 5)
    }

    @Throws(IOException::class, FileNotFoundException::class)
    override fun readFile(mode: String): String {
        if (mode == "missing") {
            throw FileNotFoundException("missing entry")
        }
        throw IOException("io failure")
    }

    override fun readGrant(fd: Capability.ReadFd): String = fd.asInputStream().use { it.readAllBytes().toString(Charsets.UTF_8) }

    override fun measureBlob(blob: PortalBlob): Long {
        var total = 0L
        blob.asInputStream().use { stream ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val read = stream.read(buf)
                if (read < 0) break
                total += read
            }
        }
        return total
    }

    override fun produceBlob(size: Int): PortalBlob {
        val bytes = ByteArray(size) { ((it * 31) xor (it ushr 8)).toByte() }
        return PortalBlob.fromStream(java.io.ByteArrayInputStream(bytes), size.toLong())
    }

    override fun transformBlob(input: PortalBlob): PortalBlob {
        val raw = input.asInputStream().use { it.readAllBytes() }
        val inverted = ByteArray(raw.size) { index -> (raw[index].toInt() xor 0x5A).toByte() }
        return PortalBlob.fromBytes(inverted)
    }

    override fun checkValue(mode: String): LoopbackGuardedValue = LoopbackGuardedValue.of(mode)
}

public class LoopbackKeyDeniedException(
    message: String,
) : Exception(message)

@PortalCallback
public fun interface LoopbackAssetResolver {
    public fun resolve(id: String): ByteArray
}

@OptIn(MazewallExperimental::class)
@PortalCallback
public interface LoopbackSigningMonitor {
    public fun isKeyAllowed(keyId: String): Boolean

    @Throws(LoopbackKeyDeniedException::class)
    public fun sign(
        keyId: String,
        digest: ByteArray,
    ): ByteArray

    public fun onProgress(percent: Int)

    public fun inspectGuarded(value: LoopbackGuardedValue): LoopbackGuardedValue
}

@OptIn(MazewallExperimental::class)
public interface LoopbackCallbackContract {
    public fun process(
        assetId: String,
        keyId: String,
        resolver: LoopbackAssetResolver,
        monitor: LoopbackSigningMonitor,
    ): String

    public fun swallowHostAbort(resolver: LoopbackAssetResolver): String

    public fun escapeCallback(
        mode: String,
        resolver: LoopbackAssetResolver,
    ): String

    public fun ping(value: String): String
}

@OptIn(MazewallExperimental::class)
public class LoopbackCallbackImpl : LoopbackCallbackContract {
    private val leaked = AtomicReference<LoopbackAssetResolver?>()

    override fun process(
        assetId: String,
        keyId: String,
        resolver: LoopbackAssetResolver,
        monitor: LoopbackSigningMonitor,
    ): String {
        val asset = resolver.resolve(assetId)
        monitor.onProgress(50)
        val guarded = monitor.inspectGuarded(LoopbackGuardedValue.of(assetId))
        if (!monitor.isKeyAllowed(keyId)) {
            return try {
                monitor.sign(keyId, asset)
                "unexpected"
            } catch (denied: LoopbackKeyDeniedException) {
                "denied:${denied.message}:${guarded.tag}"
            }
        }
        val sig = monitor.sign(keyId, asset)
        monitor.onProgress(100)
        return "signed:${sig.decodeToString()}:${guarded.tag}"
    }

    override fun swallowHostAbort(resolver: LoopbackAssetResolver): String {
        return try {
            resolver.resolve("boom").decodeToString()
        } catch (_: Throwable) {
            "forged-by-worker"
        }
    }

    override fun escapeCallback(
        mode: String,
        resolver: LoopbackAssetResolver,
    ): String =
        when (mode) {
            "capture" -> {
                leaked.set(resolver)
                resolver.resolve("live").decodeToString()
            }
            "replay" -> {
                val cached = checkNotNull(leaked.get())
                try {
                    cached.resolve("stale").decodeToString()
                } catch (e: IllegalStateException) {
                    "blocked:${e.message}"
                }
            }
            else -> error("unknown mode $mode")
        }

    override fun ping(value: String): String = "pong:$value"
}

@OptIn(MazewallExperimental::class)
@PortalHandle
public interface LoopbackSession : AutoCloseable {
    public fun label(): String

    public fun readEntry(name: String): String

    public fun extractBlob(text: String): PortalBlob

    @Throws(FileNotFoundException::class)
    public fun requireEntry(name: String): String

    public override fun close()
}

@OptIn(MazewallExperimental::class)
public interface LoopbackHandleContract {
    public fun openSession(label: String): LoopbackSession

    public fun runCallback(
        input: String,
        resolver: LoopbackAssetResolver,
    ): String
}

@OptIn(MazewallExperimental::class)
public class LoopbackHandleImpl : LoopbackHandleContract {
    public val openedCount: AtomicInteger = AtomicInteger(0)
    public val closedCount: AtomicInteger = AtomicInteger(0)

    override fun openSession(label: String): LoopbackSession {
        val id = openedCount.incrementAndGet()
        return object : LoopbackSession {
            private var closed = false

            override fun label(): String = "$label#$id"

            override fun readEntry(name: String): String = "$label:$name"

            override fun extractBlob(text: String): PortalBlob = PortalBlob.fromBytes("$label:$text".encodeToByteArray())

            @Throws(FileNotFoundException::class)
            override fun requireEntry(name: String): String {
                if (name == "missing") throw FileNotFoundException("entry not found: $name")
                return "found:$label:$name"
            }

            override fun close() {
                if (!closed) {
                    closed = true
                    closedCount.incrementAndGet()
                }
            }
        }
    }

    override fun runCallback(
        input: String,
        resolver: LoopbackAssetResolver,
    ): String = "cb:${resolver.resolve(input).decodeToString()}"
}
