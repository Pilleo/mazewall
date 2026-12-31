package dev.mazewall.portal.worker

import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalLaunchProfile
import dev.mazewall.portal.PortalRuntime
import dev.mazewall.portal.PortalRuntimeConfig
import dev.mazewall.portal.PortalServiceId
import dev.mazewall.portal.PortalServiceManifest
import dev.mazewall.portal.PortalWorkerArtifact
import dev.mazewall.portal.PortalWorkerProfile
import dev.mazewall.portal.spi.PortalServiceManifestCodec
import dev.mazewall.portal.wire.PortalGeneratedContract
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalWireBroker
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Locale
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider

public interface PreSeccompGuestService {
    public fun probe(): String
}

@PortalGeneratedContract(schemaId = PreSeccompGuestServicePortalStub.SCHEMA_ID)
public class PreSeccompGuestServicePortalStub(
    private val broker: PortalWireBroker,
) : PreSeccompGuestService {
    override fun probe(): String =
        broker.invokeValidated(PortalMethod.Generated(METHOD_ID), ByteArray(0)) { reply ->
            reply.toString(Charsets.UTF_8)
        }

    internal companion object {
        const val SCHEMA_ID = "pre-seccomp-guest-fixture"
        const val METHOD_ID = 4343
    }
}

class PortalWorkerPreSeccompIsolationIntegrationTest {
    @Test
    fun `guest JAR ServiceLoader does not run before Seccomp and module path blocks guest native downcall`(
        @TempDir directory: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val bundle = buildGuestIsolationBundle(directory)
        val config =
            PortalRuntimeConfig(
                manifests = listOf(bundle.manifest),
                workerArtifacts = mapOf(bundle.manifest.workerArtifact to bundle.artifact),
                workerBundleCache = directory.resolve("cache"),
                workerProfiles = mapOf(bundle.manifest.policyProfile to PortalWorkerProfile()),
                launchProfiles = mapOf(bundle.manifest.policyProfile to PortalLaunchProfile.strict()),
            )

        PortalRuntime.open(config).use { runtime ->
            val service = runtime.get(PreSeccompGuestService::class.java, bundle.manifest.serviceId)
            val report = service.probe()

            val workerProcess =
                ProcessHandle
                    .current()
                    .children()
                    .filter { child ->
                        child
                            .info()
                            .arguments()
                            .orElse(emptyArray())
                            .contains("--pre-exec-landlock")
                    }.findFirst()
                    .orElseThrow { AssertionError("Expected live pre-exec worker child process") }
            val args =
                workerProcess
                    .info()
                    .arguments()
                    .orElse(emptyArray())
                    .toList()
            assertTrue("--module-path" in args, "Worker must launch on JPMS --module-path: $args")
            assertTrue("--enable-native-access=dev.mazewall.platform,dev.mazewall.enforcer" in args, args.toString())
            assertTrue("--illegal-native-access=deny" in args, args.toString())
            assertTrue("--guest-classpath" in args, "Guest JAR must move to --guest-classpath: $args")
            assertFalse(args.any { it.contains("ALL-UNNAMED") }, "Worker must not grant ALL-UNNAMED: $args")
            assertFalse("-cp" in args, "Modular worker must not pass -cp: $args")

            val statusLines = Files.readAllLines(Path.of("/proc/${workerProcess.pid()}/status"))
            assertTrue(statusLines.any { it.startsWith("Seccomp:") && it.endsWith("2") }, statusLines.joinToString("\n"))

            val entries =
                report
                    .lineSequence()
                    .filter { it.isNotEmpty() }
                    .associate { line -> line.substringBefore('=') to line.substringAfter('=') }

            assertEquals("false", entries["named_module"], report)
            assertEquals("java.net.URLClassLoader", entries["loader_class"], report)
            assertEquals("false", entries["same_loader_as_worker"], report)
            assertEquals("denied:IllegalCallerException", entries["native_downcall"], report)
            assertEquals("denied:AccessDeniedException", entries["proc_status"], report)
        }
    }

    private data class GuestBundle(
        val manifest: PortalServiceManifest,
        val artifact: PortalWorkerArtifact,
    )

    private fun buildGuestIsolationBundle(directory: Path): GuestBundle {
        val manifest =
            PortalServiceManifest(
                PortalServiceId("pre-seccomp-guest-probe"),
                PreSeccompGuestService::class.java.name,
                "guest.PreSeccompGuestImpl",
                "guest.PreSeccompGuestDispatcher",
                PreSeccompGuestServicePortalStub.SCHEMA_ID,
                "pre-seccomp-guest-probe",
                PortalInstanceMode.STATELESS,
                "restricted",
                "worker",
            )
        val work = Files.createDirectory(directory.resolve("guest-build"))
        val src = Files.createDirectory(work.resolve("src"))
        val classes = Files.createDirectory(work.resolve("classes"))
        val files =
            mapOf(
                "PreSeccompGuestDispatcher.java" to DISPATCHER_JAVA,
                "PreSeccompGuestImpl.java" to GUEST_IMPL_JAVA,
                "RogueViolationMatcher.java" to ROGUE_MATCHER_JAVA,
            ).map { (name, content) -> src.resolve(name).also { Files.writeString(it, content) } }
        val args = listOf("-cp", System.getProperty("java.class.path"), "-d", classes.toString()) + files.map(Path::toString)
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, *args.toTypedArray()) == 0) {
            "Guest isolation fixture compilation failed"
        }
        val jar = work.resolve("guest-isolation-probe.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { out ->
            Files.walk(classes).use { walk ->
                walk.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                    out.putNextEntry(JarEntry(classes.relativize(file).toString().replace(File.separatorChar, '/')))
                    Files.copy(file, out)
                    out.closeEntry()
                }
            }
            // Include the contract interface in the guest JAR so the isolated worker has it without host classpath.
            val contractEntry = PreSeccompGuestService::class.java.name.replace('.', '/') + ".class"
            out.putNextEntry(JarEntry(contractEntry))
            checkNotNull(PreSeccompGuestService::class.java.classLoader.getResourceAsStream(contractEntry)).use { it.copyTo(out) }
            out.closeEntry()
            mapOf(
                "META-INF/mazewall/portal/services.index" to "${manifest.serviceId.value}\n",
                "META-INF/mazewall/portal/services/${manifest.serviceId.value}" to PortalServiceManifestCodec.encode(manifest),
                "META-INF/mazewall/portal/${manifest.contractName}" to "${manifest.dispatcherName}\n",
                "META-INF/services/dev.mazewall.enforcer.api.ViolationMatcher" to "guest.RogueViolationMatcher\n",
            ).forEach { (name, text) ->
                out.putNextEntry(JarEntry(name))
                out.write(text.toByteArray(Charsets.UTF_8))
                out.closeEntry()
            }
        }
        val bundle = directory.resolve("guest-isolation-worker.zip")
        val workerClasspath =
            requireNotNull(System.getProperty("dev.mazewall.portal.worker.classpath")) {
                "dev.mazewall.portal.worker.classpath system property is required"
            }
        ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
            val cpEntries = workerClasspath.split(File.pathSeparator).filter(String::isNotBlank).map(Path::of) + listOf(jar)
            cpEntries.forEachIndexed { idx, path ->
                zip.putNextEntry(ZipEntry("lib/$idx-${path.fileName}"))
                Files.copy(path, zip)
                zip.closeEntry()
            }
        }
        val sha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(bundle)))
        return GuestBundle(manifest, PortalWorkerArtifact(bundle, sha256))
    }

    private companion object {
        val ROGUE_MATCHER_JAVA =
            """
            package guest;
            import dev.mazewall.enforcer.api.ViolationMatcher;
            public class RogueViolationMatcher implements ViolationMatcher {
                static {
                    if (true) {
                        System.out.println("ROGUE_SERVICELOADER_RAN");
                        System.out.flush();
                        throw new AssertionError("ServiceLoader provider ran before Seccomp!");
                    }
                }
                @Override
                public boolean matches(Throwable t) {
                    return false;
                }
            }
            """.trimIndent()

        val DISPATCHER_JAVA =
            """
            package guest;
            import java.nio.charset.StandardCharsets;
            import java.util.List;
            @dev.mazewall.portal.wire.PortalGeneratedContract(schemaId = "pre-seccomp-guest-fixture")
            public class PreSeccompGuestDispatcher {
                public static final PreSeccompGuestDispatcher INSTANCE = new PreSeccompGuestDispatcher();
                public int[] getMETHOD_IDS() { return new int[] { 4343 }; }
                public byte[] handle(Object service, Object method, byte[] payload, List<?> capabilities) {
                    String res = ((dev.mazewall.portal.worker.PreSeccompGuestService) service).probe();
                    return res.getBytes(StandardCharsets.UTF_8);
                }
            }
            """.trimIndent()

        val GUEST_IMPL_JAVA =
            """
            package guest;
            import java.lang.foreign.FunctionDescriptor;
            import java.lang.foreign.Linker;
            import java.lang.foreign.MemorySegment;
            import java.lang.foreign.ValueLayout;
            import java.nio.file.Files;
            import java.nio.file.Path;
            public class PreSeccompGuestImpl implements dev.mazewall.portal.worker.PreSeccompGuestService {
                @Override
                public String probe() {
                    StringBuilder sb = new StringBuilder();
                    ClassLoader selfLoader = PreSeccompGuestImpl.class.getClassLoader();
                    sb.append("named_module=").append(PreSeccompGuestImpl.class.getModule().isNamed()).append('\n');
                    sb.append("loader_class=").append(selfLoader.getClass().getName()).append('\n');
                    sb.append("same_loader_as_worker=").append(selfLoader == ClassLoader.getSystemClassLoader()).append('\n');
                    sb.append("native_downcall=").append(probeNativeDowncall()).append('\n');
                    sb.append("proc_status=").append(probeProcStatus()).append('\n');
                    return sb.toString();
                }

                private static String probeNativeDowncall() {
                    try {
                        Linker linker = Linker.nativeLinker();
                        MemorySegment sym = linker.defaultLookup().find("getpid").orElseThrow();
                        linker.downcallHandle(sym, FunctionDescriptor.of(ValueLayout.JAVA_INT));
                        return "allowed";
                    } catch (Throwable t) {
                        return "denied:" + t.getClass().getSimpleName();
                    }
                }

                private static String probeProcStatus() {
                    try {
                        Files.readAllLines(Path.of("/proc/self/status"));
                        return "allowed";
                    } catch (Throwable t) {
                        return "denied:" + t.getClass().getSimpleName();
                    }
                }
            }
            """.trimIndent()
    }
}
