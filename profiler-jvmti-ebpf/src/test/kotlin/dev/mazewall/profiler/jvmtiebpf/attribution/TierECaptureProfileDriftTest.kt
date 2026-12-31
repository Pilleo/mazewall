package dev.mazewall.profiler.jvmtiebpf.attribution

import java.lang.classfile.ClassFile
import java.lang.reflect.AccessFlag
import java.net.URI
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class TierECaptureProfileDriftTest {
    @Test
    fun `kotlin binding manifest matches native binding_manifest_hpp 1 to 1`() {
        val repoRoot =
            generateSequence(Path.of("").toAbsolutePath()) { it.parent }
                .first { Files.exists(it.resolve("gradlew")) }
        val header = Files.readString(repoRoot.resolve("profiler-jvmti-ebpf/native/include/binding_manifest.hpp"))
        val classifyEntries =
            Regex("""if \(name == "([^"]+)" && descriptor == "([^"]+)"\) return BindingKind::([a-z0-9_]+);""")
                .findAll(header)
                .map { match -> Triple(match.groupValues[3], match.groupValues[1], match.groupValues[2]) }
                .toList()
        val nameEntries =
            Regex("""case BindingKind::([a-z0-9_]+): return "([^"]+)";""")
                .findAll(header)
                .associate { match -> match.groupValues[1] to match.groupValues[2] }

        assertEquals(29, TierECaptureBinding.entries.size)
        assertEquals(29, classifyEntries.size, "expected 29 classify entries in binding_manifest.hpp")
        val nativeByWireName =
            classifyEntries.associate { (enumName, method, descriptor) ->
                val wireName = checkNotNull(nameEntries[enumName]) { "missing wire name for $enumName" }
                wireName to (method to descriptor)
            }
        val kotlinByWireName =
            TierECaptureBinding.entries.associate { binding ->
                binding.wireName to binding
            }
        assertEquals(nativeByWireName.keys, kotlinByWireName.keys)
        for ((wireName, pair) in nativeByWireName) {
            val (method, descriptor) = pair
            val binding = checkNotNull(kotlinByWireName[wireName])
            val matchesOwner =
                listOf(
                    "sun.nio.fs.UnixNativeDispatcher",
                    "sun.nio.ch.UnixFileDispatcherImpl",
                    "sun.nio.ch.SocketDispatcher",
                    "sun.nio.ch.Net",
                    "sun.nio.ch.DatagramChannelImpl",
                    "sun.nio.ch.UnixDomainSockets",
                    "java.io.FileInputStream",
                    "java.io.FileOutputStream",
                    "java.io.RandomAccessFile",
                    "java.lang.ProcessImpl",
                ).any { owner -> binding.matchesFrame(owner, method, descriptor) }
            assertTrue(matchesOwner, "mismatch for $wireName ($method$descriptor)")
        }
    }

    @Test
    fun `every declared binding exists as an ACC_NATIVE method on JDK 25`() {
        val jrt = FileSystems.getFileSystem(URI.create("jrt:/"))
        val classOwners =
            mapOf(
                "unix-open0" to "sun/nio/fs/UnixNativeDispatcher",
                "unix-openat0" to "sun/nio/fs/UnixNativeDispatcher",
                "unix-close0" to "sun/nio/fs/UnixNativeDispatcher",
                "unix-unlink0" to "sun/nio/fs/UnixNativeDispatcher",
                "unix-unlinkat0" to "sun/nio/fs/UnixNativeDispatcher",
                "unix-mkdir0" to "sun/nio/fs/UnixNativeDispatcher",
                "unix-rmdir0" to "sun/nio/fs/UnixNativeDispatcher",
                "unix-rename0" to "sun/nio/fs/UnixNativeDispatcher",
                "unix-renameat0" to "sun/nio/fs/UnixNativeDispatcher",
                "unix-chmod0" to "sun/nio/fs/UnixNativeDispatcher",
                "unix-stat0" to "sun/nio/fs/UnixNativeDispatcher",
                "unix-lstat0" to "sun/nio/fs/UnixNativeDispatcher",
                "unix-access0" to "sun/nio/fs/UnixNativeDispatcher",
                "file-read0" to "sun/nio/ch/UnixFileDispatcherImpl",
                "file-write0" to "sun/nio/ch/UnixFileDispatcherImpl",
                "file-close-int-fd" to "sun/nio/ch/UnixFileDispatcherImpl",
                "socket-read0" to "sun/nio/ch/SocketDispatcher",
                "socket-write0" to "sun/nio/ch/SocketDispatcher",
                "net-socket0" to "sun/nio/ch/Net",
                "net-bind0" to "sun/nio/ch/Net",
                "net-connect0" to "sun/nio/ch/Net",
                "net-accept" to "sun/nio/ch/Net",
                "datagram-send0" to "sun/nio/ch/DatagramChannelImpl",
                "fis-open0" to "java/io/FileInputStream",
                "fos-open0" to "java/io/FileOutputStream",
                "raf-open0" to "java/io/RandomAccessFile",
                "unix-domain-connect0" to "sun/nio/ch/UnixDomainSockets",
                "unix-domain-bind0" to "sun/nio/ch/UnixDomainSockets",
                "process-fork-and-exec" to "java/lang/ProcessImpl",
            )
        assertEquals(TierECaptureBinding.entries.map { it.wireName }.toSet(), classOwners.keys)
        val parsedCache = mutableMapOf<String, Set<String>>()
        for (binding in TierECaptureBinding.entries) {
            val internalName = checkNotNull(classOwners[binding.wireName])
            val nativeMethods =
                parsedCache.getOrPut(internalName) {
                    val classBytes = Files.readAllBytes(jrt.getPath("/modules/java.base/$internalName.class"))
                    val model = ClassFile.of().parse(classBytes)
                    model
                        .methods()
                        .filter { it.flags().has(AccessFlag.NATIVE) }
                        .map { "${it.methodName().stringValue()}${it.methodType().stringValue()}" }
                        .toSet()
                }
            val found = nativeMethods.any { sig ->
                val split = sig.indexOf('(')
                binding.matchesFrame(internalName.replace('/', '.'), sig.substring(0, split), sig.substring(split))
            }
            assertTrue(found, "missing ACC_NATIVE binding ${binding.wireName} on $internalName (available: $nativeMethods)")
        }
    }

    @Test
    fun `named control plane presets parse cleanly and omit data plane read0 write0`() {
        val files = TierECaptureProfile.fromProperty("files")
        val network = TierECaptureProfile.fromProperty("network")
        val process = TierECaptureProfile.fromProperty("process")
        assertEquals(17, files.bindings.size)
        assertTrue(TierECaptureBinding.FILE_READ0 !in files.bindings)
        assertTrue(TierECaptureBinding.FILE_WRITE0 !in files.bindings)
        assertEquals(7, network.bindings.size)
        assertTrue(TierECaptureBinding.SOCKET_READ0 !in network.bindings)
        assertTrue(TierECaptureBinding.SOCKET_WRITE0 !in network.bindings)
        assertEquals(listOf(TierECaptureBinding.PROCESS_FORK_AND_EXEC), process.bindings)
        assertEquals(TierECaptureProfile.Full, TierECaptureProfile.fromProperty("full"))
        assertEquals(listOf(TierECaptureBinding.UNIX_OPENAT0), TierECaptureProfile.fromProperty("jdk25-unix-openat0").bindings)
    }
}
