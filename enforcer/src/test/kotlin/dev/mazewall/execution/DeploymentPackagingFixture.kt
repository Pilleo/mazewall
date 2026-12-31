package dev.mazewall.enforcer.api.execution

import dev.mazewall.platform.process.JvmChildProcess
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import java.util.zip.CRC32
import java.util.zip.ZipInputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Real finished artifacts and real Boot launcher; no synthetic URL handlers/loaders. */
internal object DeploymentPackagingFixture {
    private class CompiledFixtures(
        val standardOperation: ByteArray,
        val inheritedBase: ByteArray,
        val inheritedOperation: ByteArray,
        val launch: ByteArray,
    )

    private val fixtures: CompiledFixtures by lazy {
        val work = Files.createTempDirectory("mazewall-deployment-fixture-")
        try {
            val classes = Files.createDirectories(work.resolve("classes"))
            val baseSource = Files.writeString(work.resolve("Base.java"), "package fixture; public class Base { public int call() { return 42; } }")
            val standardSource = Files.writeString(work.resolve("Operation.java"), "package fixture; public class Operation { public int call() { return 42; } }")
            val compiler = checkNotNull(ToolProvider.getSystemJavaCompiler()) { "System Java compiler unavailable" }
            assertEquals(0, compiler.run(null, null, null, "-d", classes.toString(), standardSource.toString()))
            val standardOperation = Files.readAllBytes(classes.resolve("fixture/Operation.class"))
            val launchSource =
                Files.writeString(
                    work.resolve("Launch.java"),
                    """
                    package fixture;
                    public class Launch {
                        public static void main(String[] args) throws Exception {
                            Class<?> operation = Class.forName("fixture.Operation");
                            System.out.println("ORIGIN=" + operation.getProtectionDomain().getCodeSource().getLocation());
                            System.out.println("RESOURCE=" + operation.getClassLoader().getResource("fixture/Operation.class"));
                            for (java.net.URL url : ((java.net.URLClassLoader) operation.getClassLoader()).getURLs()) System.out.println("INPUT=" + url);
                            java.net.URL[] urls = java.util.Arrays.stream(System.getProperty("task8.probe.classpath").split(java.io.File.pathSeparator))
                                .map(p -> { try { return java.nio.file.Path.of(p).toUri().toURL(); } catch (Exception e) { throw new RuntimeException(e); } })
                                .toArray(java.net.URL[]::new);
                            try (java.net.URLClassLoader probe = new java.net.URLClassLoader(urls, ClassLoader.getSystemClassLoader())) {
                                probe.loadClass(System.getProperty("task8.probe.class", "dev.mazewall.enforcer.api.execution.DeploymentOriginProbe")).getMethod("run", Class.class, String[].class)
                                    .invoke(null, operation, args);
                            }
                        }
                    }
                    """.trimIndent(),
                )
            assertEquals(0, compiler.run(null, null, null, "-cp", classes.toString(), "-d", classes.toString(), launchSource.toString()))
            val launch = Files.readAllBytes(classes.resolve("fixture/Launch.class"))
            val inheritedDir = Files.createDirectories(work.resolve("inherited"))
            val inheritedSource = Files.writeString(inheritedDir.resolve("Operation.java"), "package fixture; public class Operation extends Base {}")
            assertEquals(0, compiler.run(null, null, null, "-d", inheritedDir.toString(), inheritedSource.toString(), baseSource.toString()))
            CompiledFixtures(
                standardOperation = standardOperation,
                inheritedBase = Files.readAllBytes(inheritedDir.resolve("fixture/Base.class")),
                inheritedOperation = Files.readAllBytes(inheritedDir.resolve("fixture/Operation.class")),
                launch = launch,
            )
        } finally {
            work.toFile().deleteRecursively()
        }
    }

    fun compile(
        root: Path,
        inherited: Boolean = false,
    ): Path {
        val classes = Files.createDirectories(root.resolve("classes"))
        val fixtureDir = Files.createDirectories(classes.resolve("fixture"))
        if (inherited) {
            Files.write(fixtureDir.resolve("Base.class"), fixtures.inheritedBase)
            Files.write(fixtureDir.resolve("Operation.class"), fixtures.inheritedOperation)
        } else {
            Files.write(fixtureDir.resolve("Operation.class"), fixtures.standardOperation)
        }
        Files.writeString(classes.resolve("application.properties"), "fixture=reviewed\n")
        return classes
    }

    fun boot(
        root: Path,
        library: Boolean,
        modifyLoader: Boolean = false,
        nestedMutation: String? = null,
        inherited: Boolean = false,
    ): Path {
        val operationBytes = if (inherited) fixtures.inheritedOperation else fixtures.standardOperation
        val propertiesBytes = "fixture=reviewed\n".toByteArray(Charsets.UTF_8)
        val manifest = Manifest().apply {
            mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
            mainAttributes[Attributes.Name.MAIN_CLASS] = "org.springframework.boot.loader.launch.JarLauncher"
            mainAttributes.putValue("Start-Class", "fixture.Launch")
        }
        val jar = root.resolve("application.jar")
        JarOutputStream(Files.newOutputStream(jar), manifest).use { output ->
            copyBootLoaderEntries(output, modifyLoader)
            write(output, "BOOT-INF/classes/", byteArrayOf())
            write(output, "BOOT-INF/classes/fixture/Launch.class", fixtures.launch)
            if (library) {
                writeNestedOperationLibrary(output, operationBytes, propertiesBytes, nestedMutation)
            } else {
                write(output, "BOOT-INF/classes/fixture/Operation.class", operationBytes)
                write(output, "BOOT-INF/classes/application.properties", propertiesBytes)
            }
            if (inherited) writeInheritedBaseLibrary(output)
        }
        return jar
    }

    private fun copyBootLoaderEntries(
        output: JarOutputStream,
        modifyLoader: Boolean,
    ) {
        ZipInputStream(checkNotNull(javaClass.getResourceAsStream("/packaging/spring-boot-loader-4.1.1.jar"))).use { input ->
            var entry = input.nextEntry
            while (entry != null) {
                if (entry.name != "META-INF/MANIFEST.MF") {
                    val bytes = input.readAllBytes()
                    maybeMutateBootLoaderClass(entry.name, bytes, modifyLoader)
                    write(output, entry.name, bytes)
                }
                entry = input.nextEntry
            }
        }
    }

    private fun maybeMutateBootLoaderClass(
        entryName: String,
        bytes: ByteArray,
        modifyLoader: Boolean,
    ) {
        if (!modifyLoader || entryName != "org/springframework/boot/loader/launch/LaunchedClassLoader.class") return
        // Harmless SourceFile mutation: executable but not supported original loader bytes.
        val marker = "LaunchedClassLoader.java".toByteArray()
        val index = bytes.indices.first { offset -> offset + marker.size <= bytes.size && marker.indices.all { bytes[offset + it] == marker[it] } }
        bytes[index] = 'C'.code.toByte()
    }

    private fun writeNestedOperationLibrary(
        output: JarOutputStream,
        operationBytes: ByteArray,
        propertiesBytes: ByteArray,
        nestedMutation: String?,
    ) {
        val inner = ByteArrayOutputStream()
        JarOutputStream(inner).use { nested ->
            write(nested, "fixture/Operation.class", operationBytes)
            write(nested, "application.properties", propertiesBytes)
            if (nestedMutation == "traversal") write(nested, "../outside.txt", "escape".toByteArray())
            if (nestedMutation == "duplicate") write(nested, "fixture/Duplicate.class", operationBytes)
            if (nestedMutation?.startsWith("central-") == true) {
                write(nested, "first.properties", "first".toByteArray())
                write(nested, "other.properties", "other".toByteArray())
            }
        }
        val innerBytes = inner.toByteArray()
        if (nestedMutation == "duplicate") replaceEntryName(innerBytes, "fixture/Duplicate.class", "fixture/Operation.class")
        if (nestedMutation?.startsWith("central-") == true) mutateCentralOnly(innerBytes, nestedMutation)
        write(output, "BOOT-INF/lib/operation.jar", innerBytes, true)
    }

    private fun writeInheritedBaseLibrary(output: JarOutputStream) {
        val base = ByteArrayOutputStream()
        JarOutputStream(base).use { write(it, "fixture/Base.class", fixtures.inheritedBase) }
        write(output, "BOOT-INF/lib/base.jar", base.toByteArray(), true)
    }

    private fun replaceEntryName(
        bytes: ByteArray,
        original: String,
        replacement: String,
    ) {
        val before = original.toByteArray()
        val after = replacement.toByteArray()
        assertEquals(before.size, after.size)
        bytes.indices.filter { offset -> offset + before.size <= bytes.size && before.indices.all { bytes[offset + it] == before[it] } }.forEach { offset -> after.copyInto(bytes, offset) }
    }

    private fun mutateCentralOnly(
        bytes: ByteArray,
        mutation: String,
    ) {
        val buffer = java.nio.ByteBuffer
            .wrap(bytes)
            .order(java.nio.ByteOrder.LITTLE_ENDIAN)
        val records = bytes.indices.filter { it + 46 <= bytes.size && buffer.getInt(it) == 0x02014b50 }
        val original = "other.properties".toByteArray()
        val record = records.single { offset ->
            val length = buffer.getShort(offset + 28).toInt() and 0xffff
            length == original.size && original.indices.all { bytes[offset + 46 + it] == original[it] }
        }
        when (mutation) {
            "central-duplicate" -> "first.properties".toByteArray().copyInto(bytes, record + 46)
            "central-traversal" -> "../xx.properties".toByteArray().copyInto(bytes, record + 46)
            "central-name" -> "third.properties".toByteArray().copyInto(bytes, record + 46)
            "central-crc" -> buffer.putInt(record + 16, buffer.getInt(record + 16) xor 1)
            "central-size" -> buffer.putInt(record + 24, buffer.getInt(record + 24) + 1)
            "central-budget" -> buffer.putInt(record + 24, 256 * 1024 * 1024 + 1)
            "central-count" -> {
                val end = bytes.indices.last { it + 22 <= bytes.size && buffer.getInt(it) == 0x06054b50 }
                buffer.putShort(end + 8, (records.size - 1).toShort())
                buffer.putShort(end + 10, (records.size - 1).toShort())
            }
            "central-offset" -> {
                val name = "first.properties".toByteArray()
                val first = records.single { offset -> name.indices.all { bytes[offset + 46 + it] == name[it] } }
                buffer.putInt(record + 42, buffer.getInt(first + 42))
            }
            else -> error("Unknown central-only fixture mutation")
        }
        // Local headers and data remain untouched: only loader-facing central records change.
    }

    fun launch(
        jar: Path,
        vararg arguments: String,
        probeClass: String = "dev.mazewall.enforcer.api.execution.DeploymentOriginProbe",
        tieredStopAtLevel1: Boolean = false,
    ): String {
        val agent = System.getProperty("mazewall.test.childCoverage.agent")
        val directory = System.getProperty("mazewall.test.childCoverage.directory")
        check((agent == null) == (directory == null)) { "Owned child coverage requires both agent and output directory" }
        val executionData = directory?.let {
            val ownedDirectory = Path.of(it)
            check(Files.isDirectory(ownedDirectory)) { "Missing owned child coverage directory" }
            ownedDirectory.resolve("boot-${java.util.UUID.randomUUID()}.exec").also { path ->
                check(!Files.exists(path)) { "Child coverage must be fresh" }
            }
        }
        val coverageOptions = if (executionData == null) {
            emptyList()
        } else {
            check(Files.isRegularFile(Path.of(checkNotNull(agent)))) { "Missing trusted child coverage agent" }
            listOf("-javaagent:$agent=destfile=$executionData,append=false,includes=dev.mazewall.*")
        }
        val jvmBudgetFlags =
            listOf("-Xmx128m", "-Xms64m") +
                if (tieredStopAtLevel1) listOf("-XX:TieredStopAtLevel=1") else emptyList()
        val logFile = jar.resolveSibling("boot-launch-${java.util.UUID.randomUUID()}.log")
        val builder = ProcessBuilder(
            listOf(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            ) +
                coverageOptions +
                jvmBudgetFlags +
                listOf(
                "--enable-native-access=ALL-UNNAMED",
                "-Dtask8.probe.classpath=${System.getProperty("java.class.path")}",
                "-Dtask8.probe.class=$probeClass",
                "-jar",
                jar.toString(),
            ) +
                arguments.asList(),
        ).redirectErrorStream(true).redirectOutput(logFile.toFile())
        JvmChildProcess.stripInheritedJvmOptions(builder.environment())

        fun readOutput(): String =
            if (Files.isRegularFile(logFile)) {
                Files.newInputStream(logFile).use { it.readNBytes(65536).toString(Charsets.UTF_8) }
            } else {
                ""
            }

        val process = builder.start()
        try {
            if (!process.waitFor(30, TimeUnit.SECONDS)) {
                throw AssertionError("Boot fixture must finish\n${readOutput()}")
            }
            val output = readOutput()
            assertEquals(0, process.exitValue(), output)
            executionData?.let {
                assertTrue(Files.isRegularFile(it) && Files.size(it) > 0, "Configured Boot child must produce owned coverage")
            }
            return output
        } finally {
            if (process.isAlive) process.destroyForcibly()
            assertTrue(process.waitFor(5, TimeUnit.SECONDS), "Boot fixture must be physically reaped")
            Files.deleteIfExists(logFile)
        }
    }

    private fun write(
        output: JarOutputStream,
        name: String,
        bytes: ByteArray,
        stored: Boolean = false,
    ) {
        val entry = JarEntry(name)
        if (stored) {
            entry.method = JarEntry.STORED
            entry.size = bytes.size.toLong()
            entry.compressedSize = entry.size
            entry.crc = CRC32().apply { update(bytes) }.value
        }
        output.putNextEntry(entry)
        output.write(bytes)
        output.closeEntry()
    }
}
