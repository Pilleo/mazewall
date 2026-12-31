package dev.mazewall.portal

import dev.mazewall.portal.spi.PortalServiceManifestCodec
import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.spi.WorkerBundleMaterializer
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalGeneratedContract
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalWireBroker
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Locale
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider

interface ValidatedReplyService {
    fun call(mode: String): String
}

interface SecondaryReplyService : ValidatedReplyService

@OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
@PortalGeneratedContract("validated-reply-fixture")
class SecondaryReplyServicePortalStub(
    broker: PortalWireBroker,
) : SecondaryReplyService {
    private val delegate = ValidatedReplyServicePortalStub(broker)

    override fun call(mode: String): String = delegate.callWithMethod(4243, mode)
}

@OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
@PortalGeneratedContract("validated-reply-fixture")
class ValidatedReplyServicePortalStub(
    private val broker: PortalWireBroker,
) : ValidatedReplyService {
    override fun call(mode: String): String = callWithMethod(4242, mode)

    internal fun callWithMethod(
        methodId: Int,
        mode: String,
    ): String {
        val value =
            broker.invokeValidated(PortalMethod.Generated(methodId), PortalCodec.encodeString(mode)) { bytes ->
                val reader = PortalCodec.Reader(bytes, "dev.mazewall.portal.ValidatedReplyService.call.return")
                val decoded = reader.string()
                reader.requireExhausted()
                beforeReplyRelease.get()?.invoke()
                decoded
            }
        if (value == "invalid-dto") throw IllegalArgumentException("rejected by dto")
        return value
    }

    internal companion object {
        private val beforeReplyRelease = ThreadLocal<() -> Unit>()

        fun <T> holdReplyWhile(
            beforeRelease: () -> Unit,
            call: () -> T,
        ): T {
            beforeReplyRelease.set(beforeRelease)
            return try {
                call()
            } finally {
                beforeReplyRelease.remove()
            }
        }
    }
}

internal fun validatedReplyWorkerBundle(
    directory: Path,
    manifest: PortalServiceManifest,
    additionalManifests: List<PortalServiceManifest> = emptyList(),
): PortalWorkerArtifact {
    val manifests = listOf(manifest) + additionalManifests
    val work = Files.createTempDirectory(directory, "validated-reply-")
    val source = Files.createDirectory(work.resolve("fixture-source"))
    val classes = Files.createDirectory(work.resolve("fixture-classes"))
    val sources = mutableMapOf(
        "ValidatedReplyService.java" to "package dev.mazewall.portal; public interface ValidatedReplyService { String call(String mode); }",
        "ReplyDictionary.java" to """
            package fixture;
            import java.util.Map;
            import java.util.concurrent.atomic.AtomicInteger;
            public final class ReplyDictionary {
                private final AtomicInteger calls = new AtomicInteger();
                private final Map<String, Integer> weights = Map.of("red", 1, "blue", 2);
                public int nextCall() { return calls.incrementAndGet(); }
                public String summarize(String input) {
                    int total = 0;
                    String[] words = input.split(",", -1);
                    for (String word : words) {
                        Integer weight = weights.get(word.strip());
                        if (weight == null) throw new IllegalArgumentException("unknown dictionary entry");
                        total += weight;
                    }
                    return "entries=" + words.length + ",total=" + total;
                }
            }
        """.trimIndent(),
        "ValidatedReplyImpl.java" to """
            package fixture;
            public class ValidatedReplyImpl implements dev.mazewall.portal.ValidatedReplyService {
                private final ReplyDictionary dictionary;
                public ValidatedReplyImpl(ReplyDictionary dictionary) { this.dictionary = dictionary; }
                public String call(String mode) {
                    if (mode.startsWith("summarize:")) return dictionary.summarize(mode.substring("summarize:".length()));
                    return "pid=" + ProcessHandle.current().pid() + ",calls=" + dictionary.nextCall() + ",mode=" + mode;
                }
            }
        """.trimIndent(),
        "ValidatedReplyPortalDispatcher.java" to """
            package fixture;
            import java.nio.ByteBuffer;
            import java.nio.ByteOrder;
            import java.nio.charset.StandardCharsets;
            @dev.mazewall.portal.wire.PortalGeneratedContract(schemaId = "${manifest.schemaId}")
            public class ValidatedReplyPortalDispatcher {
                public static final ValidatedReplyPortalDispatcher INSTANCE = new ValidatedReplyPortalDispatcher();
                public int[] getMETHOD_IDS() { return new int[] {4242}; }
                public byte[] handle(Object service, Object method, byte[] payload, java.util.List<?> capabilities) {
                    String mode = decodeString(payload);
                    String observation = ((dev.mazewall.portal.ValidatedReplyService) service).call(mode);
                    if ("malformed-trailing".equals(mode)) {
                        byte[] encoded = encodeString(observation);
                        byte[] out = java.util.Arrays.copyOf(encoded, encoded.length + 1);
                        out[encoded.length] = 9;
                        return out;
                    }
                    if ("malformed-bool".equals(mode)) {
                        return new byte[] {2};
                    }
                    if ("remote-business-error".equals(mode)) {
                        throw new IllegalArgumentException("business failure");
                    }
                    if ("host-dto-reject".equals(mode)) {
                        return encodeString("invalid-dto");
                    }
                    return encodeString(observation);
                }
                private static String decodeString(byte[] payload) {
                    ByteBuffer buf = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN);
                    int len = buf.getInt();
                    byte[] raw = new byte[len];
                    buf.get(raw);
                    if (buf.hasRemaining()) throw new IllegalArgumentException("trailing fixture bytes");
                    return new String(raw, StandardCharsets.UTF_8);
                }
                private static byte[] encodeString(String value) {
                    byte[] raw = value.getBytes(StandardCharsets.UTF_8);
                    return ByteBuffer.allocate(4 + raw.length).order(ByteOrder.BIG_ENDIAN).putInt(raw.length).put(raw).array();
                }
            }
        """.trimIndent(),
    )
    if (additionalManifests.isNotEmpty()) {
        sources["SecondaryReplyService.java"] = "package dev.mazewall.portal; public interface SecondaryReplyService extends ValidatedReplyService {}"
        sources["SecondaryReplyImpl.java"] = """
            package fixture;
            public class SecondaryReplyImpl extends ValidatedReplyImpl implements dev.mazewall.portal.SecondaryReplyService {
                public SecondaryReplyImpl(ReplyDictionary dictionary) { super(dictionary); }
            }
        """.trimIndent()
        sources["SecondaryReplyPortalDispatcher.java"] = """
            package fixture;
            @dev.mazewall.portal.wire.PortalGeneratedContract(schemaId = "${additionalManifests.first().schemaId}")
            public class SecondaryReplyPortalDispatcher extends ValidatedReplyPortalDispatcher {
                public static final SecondaryReplyPortalDispatcher INSTANCE = new SecondaryReplyPortalDispatcher();
                public int[] getMETHOD_IDS() { return new int[] {4243}; }
            }
        """.trimIndent()
    }
    val sourceFiles = sources.map { (name, text) -> source.resolve(name).also { Files.writeString(it, text) } }
    val arguments = listOf("-cp", System.getProperty("java.class.path"), "-d", classes.toString()) + sourceFiles.map(Path::toString)
    check(ToolProvider.getSystemJavaCompiler().run(null, null, null, *arguments.toTypedArray()) == 0) { "validated reply fixture Java compilation failed" }
    val jar = work.resolve("validated-reply-fixture.jar")
    JarOutputStream(Files.newOutputStream(jar)).use { output ->
        Files.walk(classes).use { paths ->
            paths.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                output.putNextEntry(JarEntry(classes.relativize(file).toString()))
                Files.copy(file, output)
                output.closeEntry()
            }
        }
        val metadata = buildMap {
            put("META-INF/mazewall/portal/services.index", manifests.joinToString(separator = "\n", postfix = "\n") { it.serviceId.value })
            manifests.forEach {
                put("META-INF/mazewall/portal/services/${it.serviceId.value}", PortalServiceManifestCodec.encode(it))
                put("META-INF/mazewall/portal/${it.contractName}", "${it.dispatcherName}\n")
            }
        }
        metadata.forEach { (name, text) ->
            output.putNextEntry(JarEntry(name))
            output.write(text.toByteArray(Charsets.UTF_8))
            output.closeEntry()
        }
    }
    val bundle = work.resolve("worker.zip")
    ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
        System.getProperty("dev.mazewall.portal.worker.classpath").split(File.pathSeparator).forEachIndexed { index, file ->
            val path = Path.of(file)
            check(Files.isRegularFile(path) && file.endsWith(".jar")) { "integration worker classpath must contain packaged JARs" }
            zip.putNextEntry(JarEntry("lib/$index-${path.fileName}"))
            Files.copy(path, zip)
            zip.closeEntry()
        }
        zip.putNextEntry(JarEntry("lib/validated-reply-fixture.jar"))
        Files.copy(jar, zip)
        zip.closeEntry()
    }
    val digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(bundle)).joinToString("") { "%02x".format(Locale.ROOT, it) }
    return PortalWorkerArtifact(bundle, digest)
}

internal data class ValidatedReplyBrokerFixture(
    val manifest: PortalServiceManifest,
    val config: PortalRuntimeConfig,
    val brokerClasspath: String,
    val workerLaunch: PortalWorkerLaunch,
)

internal fun validatedReplyBrokerFixture(
    directory: Path,
    mode: PortalInstanceMode = PortalInstanceMode.STATELESS,
    limits: PortalRuntimeLimits = PortalRuntimeLimits(),
    launchProfiles: Map<String, PortalLaunchProfile> = emptyMap(),
    secondaryServiceId: PortalServiceId? = null,
    secondaryIsolationGroup: String? = null,
): ValidatedReplyBrokerFixture {
    val manifest = PortalServiceManifest(
        PortalServiceId("validated-reply"),
        ValidatedReplyService::class.java.name,
        "fixture.ValidatedReplyImpl",
        "fixture.ValidatedReplyPortalDispatcher",
        "validated-reply-fixture",
        "validated-reply",
        mode,
        "restricted",
        "worker",
    )
    val secondaryManifest = secondaryServiceId?.let {
        manifest.copy(
            serviceId = it,
            contractName = "dev.mazewall.portal.SecondaryReplyService",
            implementationName = "fixture.SecondaryReplyImpl",
            dispatcherName = "fixture.SecondaryReplyPortalDispatcher",
            isolationGroup = secondaryIsolationGroup ?: manifest.isolationGroup,
        )
    }
    val additionalManifests = listOfNotNull(secondaryManifest)
    val artifact = validatedReplyWorkerBundle(directory, manifest, additionalManifests)
    val materialized = WorkerBundleMaterializer.materialize(artifact, Files.createTempDirectory(directory, "portal-cache-"))
    val classpath = WorkerBundleMaterializer.classpath(materialized.directory)
    val config = PortalRuntimeConfig(
        listOf(manifest) + additionalManifests,
        mapOf("worker" to artifact),
        Files.createTempDirectory(directory, "runtime-cache-"),
        mapOf("restricted" to PortalWorkerProfile()),
        limits = limits,
        launchProfiles = launchProfiles,
    )
    return ValidatedReplyBrokerFixture(
        manifest = manifest,
        config = config,
        brokerClasspath = classpath,
        workerLaunch = PortalWorkerLaunch(config.manifests, artifact),
    )
}

/** A real child-only service graph and metadata; the typed host stub still exercises builtin RPC. */
internal fun ownedEchoWorkerFixture(
    directory: Path,
    manifest: PortalServiceManifest,
    echoExpression: String = "value",
): Path {
    val source = Files.createDirectory(directory.resolve("fixture-source"))
    val classes = Files.createDirectory(directory.resolve("fixture-classes"))
    val sources = mapOf(
        "OwnedEchoService.java" to "package dev.mazewall.portal; public interface OwnedEchoService { String echo(String value); }",
        "OwnedEchoImpl.java" to
            "package fixture; public class OwnedEchoImpl implements dev.mazewall.portal.OwnedEchoService { public OwnedEchoImpl() {} public String echo(String value) { return $echoExpression; } }",
        "OwnedEchoPortalDispatcher.java" to """
            package fixture;
            @dev.mazewall.portal.wire.PortalGeneratedContract(schemaId = "${manifest.schemaId}")
            public class OwnedEchoPortalDispatcher {
                public static final OwnedEchoPortalDispatcher INSTANCE = new OwnedEchoPortalDispatcher();
                public int[] getMETHOD_IDS() { return new int[] {4242}; }
                public byte[] handle(Object service, Object method, byte[] payload, java.util.List<?> capabilities) {
                    return ((dev.mazewall.portal.OwnedEchoService) service).echo(new String(payload, java.nio.charset.StandardCharsets.UTF_8)).getBytes(java.nio.charset.StandardCharsets.UTF_8);
                }
            }
        """.trimIndent(),
    ).map { (name, text) -> source.resolve(name).also { Files.writeString(it, text) } }
    val arguments = listOf("-cp", System.getProperty("java.class.path"), "-d", classes.toString()) + sources.map(Path::toString)
    check(ToolProvider.getSystemJavaCompiler().run(null, null, null, *arguments.toTypedArray()) == 0) { "worker fixture Java compilation failed" }
    val jar = directory.resolve("owned-echo-fixture.jar")
    JarOutputStream(Files.newOutputStream(jar)).use { output ->
        Files.walk(classes).use { paths ->
            paths.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                output.putNextEntry(JarEntry(classes.relativize(file).toString()))
                Files.copy(file, output)
                output.closeEntry()
            }
        }
        mapOf(
            "META-INF/mazewall/portal/services.index" to "${manifest.serviceId.value}\n",
            "META-INF/mazewall/portal/services/${manifest.serviceId.value}" to PortalServiceManifestCodec.encode(manifest),
            "META-INF/mazewall/portal/${manifest.contractName}" to "${manifest.dispatcherName}\n",
        ).forEach { (name, text) ->
            output.putNextEntry(JarEntry(name))
            output.write(text.toByteArray(Charsets.UTF_8))
            output.closeEntry()
        }
    }
    return jar
}
