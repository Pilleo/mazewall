package loopback.sample

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalBlob
import io.mazewall.portal.PortalProtocolViolation
import io.mazewall.portal.PortalTypeAdapter
import java.io.FileNotFoundException
import java.io.IOException
import java.text.ParseException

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
