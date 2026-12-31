package dev.mazewall.portal

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.portal.internal.PortalPreExecLauncher
import dev.mazewall.portal.internal.PortalWorkerModulePath
import dev.mazewall.portal.spi.PortalOpenFileLimit
import dev.mazewall.portal.spi.PortalParentResources
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path

internal class PortalPreExecLauncherTest {
    @Test
    fun `resolvePreExecReadOnlyPaths includes javaHome existing classpath entries bundle and extras`(
        @TempDir tempDir: Path,
    ) {
        val jar = Files.writeString(tempDir.resolve("worker.jar"), "jar")
        val bundle = Files.writeString(tempDir.resolve("bundle.zip"), "bundle")
        val extraJar = Files.writeString(tempDir.resolve("handler.jar"), "handler")
        val missing = tempDir.resolve("missing.jar")
        val classpath = listOf(jar.toString(), "", missing.toString()).joinToString(File.pathSeparator)

        val resolved = PortalPreExecLauncher.resolvePreExecReadOnlyPaths(classpath, bundle, listOf(extraJar, missing))
        assertTrue(Path.of(System.getProperty("java.home")).toRealPath() in resolved)
        assertTrue(jar.toRealPath() in resolved)
        assertTrue(bundle.toRealPath() in resolved)
        assertTrue(extraJar.toRealPath() in resolved)
        assertFalse(missing in resolved)

        val fakeJavaHome = Files.createDirectory(tempDir.resolve("fake-jdk"))
        val fakeEtc = Files.createDirectory(tempDir.resolve("fake-etc"))
        val javaSecurityTarget = Files.writeString(fakeEtc.resolve("java.security"), "security.provider.1=SUN\n")
        val confSec = Files.createDirectories(fakeJavaHome.resolve("conf/security"))
        Files.createSymbolicLink(confSec.resolve("java.security"), javaSecurityTarget)
        val distroResolved =
            PortalPreExecLauncher.resolvePreExecReadOnlyPaths(
                workerClasspath = "",
                javaHomeOverride = fakeJavaHome,
            )
        assertTrue(javaSecurityTarget.toRealPath() in distroResolved)
        assertFalse(fakeEtc.toRealPath() in distroResolved, "must grant only the exact symlinked config file, never /etc dir")
    }

    @Test
    fun `validateWorkerJvmArgs allows safe flags and rejects escape hatches`() {
        PortalPreExecLauncher.validateWorkerJvmArgs(
            listOf("-XX:ActiveProcessorCount=2", "-Ddev.mazewall.portal.worker.idleTimeoutMs=500"),
        )

        val forbidden =
            listOf(
                "-XX:+UsePerfData",
                "-XX:+UseContainerSupport",
                "-XX:+EnableJVMCI",
                "-XX:+UseJVMCICompiler",
                "-cp",
                "-classpath",
                "--class-path",
                "--class-path=/tmp/evil.jar",
                "@/tmp/argfile",
                "-Ddev.mazewall.portal.worker.dispatchers=evil.Dispatcher",
                "-Ddev.mazewall.test=true",
                "-javaagent:/tmp/agent.jar",
                "-agentlib:jdwp",
                "-agentpath:/tmp/libagent.so",
                "-Xbootclasspath/a:/tmp/boot",
                "-XX:OnError=sh",
                "-XX:OnOutOfMemoryError=sh",
                "--patch-module=java.base=/tmp/patch",
                "--enable-native-access=ALL-UNNAMED",
                "--illegal-native-access=allow",
                "-p",
                "-p=/tmp/mods",
                "--module-path",
                "--module-path=/tmp/mods",
                "--upgrade-module-path",
                "--upgrade-module-path=/tmp/upgrade",
                "-Xrunhprof",
                "-XX:Flags=/tmp/flags",
                "-XX:FlagsFile=/tmp/flags",
                "-Djava.system.class.loader=evil.Loader",
                "-Djava.io.tmpdir=/tmp/spoof",
                "-XX:SharedArchiveFile=/tmp/app.jsa",
                "-XX:ArchiveClassesAtExit=/tmp/app.jsa",
                "-XX:+UseAppCDS",
                "-XX:+EnableDynamicAgentLoading",
                "-XX:-DisableAttachMechanism",
                "-XX:+StartAttachListener",
            )
        for (flag in forbidden) {
            assertThrows(IllegalArgumentException::class.java, {
                PortalPreExecLauncher.validateWorkerJvmArgs(listOf(flag))
            }, flag)
        }
    }

    @Test
    fun `buildPreExecJvmArgs adds hardening flags and preserves explicit processor count`() {
        val defaulted = PortalPreExecLauncher.buildPreExecJvmArgs(listOf("-Dfoo=bar"), defaultActiveProcessors = 4)
        assertEquals(
            listOf("-Dfoo=bar", "-XX:-UsePerfData", "-XX:-UseContainerSupport", "-XX:+DisableAttachMechanism", "-XX:-EnableDynamicAgentLoading", "-XX:ActiveProcessorCount=4"),
            defaulted,
        )

        val explicit = PortalPreExecLauncher.buildPreExecJvmArgs(listOf("-XX:ActiveProcessorCount=2"), defaultActiveProcessors = 8)
        assertEquals(
            listOf("-XX:ActiveProcessorCount=2", "-XX:-UsePerfData", "-XX:-UseContainerSupport", "-XX:+DisableAttachMechanism", "-XX:-EnableDynamicAgentLoading"),
            explicit,
        )
    }

    @Test
    fun `materializeLaunchContext reflects strict vs inherited preparation and blocks command mutation`(
        @TempDir tempDir: Path,
    ) {
        val sampleCommand = listOf("java", "dev.mazewall.portal.worker.PortalWorkerMain", "/tmp/portal.sock")
        val strict = PortalLaunchProfile.strict(mapOf(PortalLaunchMarker.APPROVED to "v1"))
        val strictContext = PortalPreExecLauncher.materializeLaunchContext(sampleCommand, strict.preparation)
        assertEquals(mapOf(PortalLaunchMarker.APPROVED.environmentName to "v1"), strictContext.environment)
        assertEquals(sampleCommand, strictContext.command)

        val customPrep =
            JvmLaunchPreparation { builder ->
                assertEquals(sampleCommand, builder.command())
                builder.directory(tempDir.toFile())
                builder.environment().clear()
                builder.environment()["CUSTOM_KEY"] = "val"
                builder.environment()["JAVA_TOOL_OPTIONS"] = "-javaagent:/tmp/evil.jar"
                builder.environment()["_JAVA_OPTIONS"] = "-Xmx1g"
                builder.environment()["JDK_JAVA_OPTIONS"] = "-Dbad=1"
            }
        val customContext = PortalPreExecLauncher.materializeLaunchContext(sampleCommand, customPrep)
        assertEquals(mapOf("CUSTOM_KEY" to "val"), customContext.environment)
        assertEquals(tempDir, customContext.workingDir)

        val mutatingPrep =
            JvmLaunchPreparation { builder ->
                builder.command(listOf("java", "--extra-arg"))
            }
        assertThrows(IllegalArgumentException::class.java) {
            PortalPreExecLauncher.materializeLaunchContext(sampleCommand, mutatingPrep)
        }
    }

    @Test
    fun `PortalOpenFileLimit readSelf and verifySelfWithoutProc use getrlimit without procfs`() {
        val engine =
            MockNativeEngine().apply {
                process.onGetOpenFileLimit = { segment ->
                    segment.writeLong(0L, 64L)
                    segment.writeLong(Long.SIZE_BYTES.toLong(), 128L)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        assertEquals(PortalOpenFileLimit(64L, 128L), PortalOpenFileLimit.readSelf(engine))
        assertEquals(PortalOpenFileLimit(64L, 128L), PortalOpenFileLimit.verifySelfWithoutProc(128, engine))
        assertThrows(PortalIsolationException::class.java) {
            PortalOpenFileLimit.verifySelfWithoutProc(64, engine)
        }

        val unlimitedEngine =
            MockNativeEngine().apply {
                process.onGetOpenFileLimit = { segment ->
                    segment.writeLong(0L, 1024L)
                    segment.writeLong(Long.SIZE_BYTES.toLong(), -1L)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        assertEquals(PortalOpenFileLimit(1024L, Long.MAX_VALUE), PortalOpenFileLimit.readSelf(unlimitedEngine))
    }

    @Test
    fun `PortalParentResources preExecDigest produces canonical hashes`() {
        assertEquals("none", PortalParentResources.preExecDigest(requireCgroup = false, files = null))
        val cgroupOnly = PortalParentResources.preExecDigest(requireCgroup = true, files = null)
        val nofileOnly = PortalParentResources.preExecDigest(requireCgroup = false, files = PortalOpenFileLimit(64L, 64L))
        val both = PortalParentResources.preExecDigest(requireCgroup = true, files = PortalOpenFileLimit(64L, 64L))
        assertTrue(cgroupOnly.matches(Regex("[0-9a-f]{64}")))
        assertTrue(nofileOnly.matches(Regex("[0-9a-f]{64}")))
        assertTrue(both.matches(Regex("[0-9a-f]{64}")))
        assertEquals(3, setOf(cgroupOnly, nofileOnly, both).size)
    }

    @Test
    fun `PortalWorkerModulePath separates trusted modules from guest and rejects duplicate trusted module`(
        @TempDir tempDir: Path,
    ) {
        val workerEntries =
            System
                .getProperty("dev.mazewall.portal.worker.classpath")
                .split(File.pathSeparator)
                .filter(String::isNotBlank)
                .map(Path::of)
        val guestJar = Files.writeString(tempDir.resolve("0123456789abcdef-guest.jar"), "not-a-module")
        val split = requireNotNull(PortalWorkerModulePath.partitionOrNull(workerEntries + listOf(guestJar)))
        assertEquals(5, split.modulePath.size)
        assertTrue(guestJar in split.guestClasspath)

        val duplicatePlatform = split.modulePath.first()
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerModulePath.partitionOrNull(workerEntries + listOf(duplicatePlatform))
        }

        assertThrows(IllegalArgumentException::class.java) {
            PortalPreExecLauncher.startPreExecDirectWorker(
                spec = JvmChildSpec(mainClass = "dev.mazewall.portal.worker.PortalWorkerMain", classpath = workerEntries.joinToString(File.pathSeparator)),
                preparation = null,
                workerBundle = null,
                logNewExec = false,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalPreExecLauncher.startPreExecDirectWorker(
                spec =
                    JvmChildSpec(
                        mainClass = PortalWorkerModulePath.WORKER_MAIN_CLASS,
                        mainModule = PortalWorkerModulePath.WORKER_MODULE,
                        modulePath = split.modulePath,
                        nativeAccessModules = listOf("ALL-UNNAMED"),
                    ),
                preparation = null,
                workerBundle = null,
                logNewExec = false,
            )
        }
    }
}
