package io.mazewall.profiler.tierE.tools

import io.mazewall.testing.containers.ContainerEndpoint
import io.mazewall.testing.containers.ContainerEngine
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files

class TierETrustworthyRunnerTest {
    @Test
    fun `remote container endpoint is rejected before any benchmark artifact is created`() {
        val root = Files.createTempDirectory("tier-e-trust-root-")
        val output = Files.createTempDirectory("tier-e-trust-out-")
        try {
            val settings = TierETrustworthySettings.load(mapOf("MAZEWALL_TIER_E_RUN_LEVEL" to "smoke"))
            assertThrows(IllegalArgumentException::class.java) {
                TierETrustworthyRunner.run(
                    settings,
                    ContainerEndpoint(ContainerEngine.DOCKER, "ssh://remote"),
                    root,
                    output,
                    "fixture",
                )
            }
            assertTrue(Files.list(output).use { it.findAny().isEmpty })
        } finally {
            root.toFile().deleteRecursively()
            output.toFile().deleteRecursively()
        }
    }

    @Test
    fun `builder container runs unprivileged inside engine-owned workspace and cache volumes`() {
        val nativePkg = Files.createTempDirectory("tier-e-native-pkg-")
        try {
            val realNativePkg = nativePkg.toRealPath()
            val args = TierETrustworthyContainerCommands.builderCreateArgs(
                TierETrustworthyContainerCommands.BuilderSpec(
                    containerName = "run-1-builder",
                    workspaceVolume = "run-1-workspace",
                    cacheVolume = "cache-vol",
                    cpuSet = "0,1",
                    image = "mazewall-test-runner:latest",
                    nativeBuildType = "Release",
                    nativePackage = nativePkg,
                    expectedNativeImageId = "sha256:abc",
                    expectedNativeArchitecture = "amd64",
                ),
                isX86 = true,
            )

            assertTrue("--init" in args)
            assertFalse("--privileged" in args)
            assertFalse("--pid=host" in args)
            assertFalse("--userns=host" in args)
            assertFalse("seccomp=unconfined" in args)
            assertFalse("--user" in args)
            assertTrue("run-1-workspace:/workspace" in args)
            assertTrue("cache-vol:/benchmark-cache" in args)
            assertTrue("MAZEWALL_TIER_E_REPOSITORY_DIR=/workspace" in args)
            assertTrue("MAZEWALL_TIER_E_BUILD_CACHE_ROOT=/benchmark-cache" in args)
            assertTrue("${TierEBenchmarkBundleFingerprint.SOURCE_PATHS_ENV}=/workspace/.tier-e-source-paths.nul" in args)
            assertTrue("$realNativePkg:/native-package:ro" in args)
            assertFalse(args.any { it.contains("/artifacts") })
        } finally {
            nativePkg.toFile().deleteRecursively()
        }
    }

    @Test
    fun `build verification container uses engine-owned volumes without host bind mounts`() {
        val args = TierETrustworthyContainerCommands.verificationCreateArgs(
            containerName = "run-1-build-check",
            workspaceVolume = "run-1-workspace",
            cacheVolume = "cache-vol",
            image = "mazewall-test-runner:latest",
        )

        assertTrue("--init" in args)
        assertFalse("--privileged" in args)
        assertFalse("--userns=host" in args)
        assertFalse("--user" in args)
        assertTrue("run-1-workspace:/workspace" in args)
        assertTrue("cache-vol:/benchmark-cache" in args)
        assertTrue("/workspace/gradlew" in args)
        assertTrue("GRADLE_USER_HOME=/benchmark-cache/gradle-home" in args)
        assertEquals(2, args.count { it == "-v" })
    }

    @Test
    fun `cache volume key incorporates uid wrapper properties and image id`() {
        val tmp = Files.createTempFile("wrapper-", ".properties")
        try {
            Files.writeString(tmp, "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.9.4-bin.zip\n")
            val first = TierETrustworthyContainerCommands.cacheVolumeName(1000, tmp, "sha256:aaa")
            val second = TierETrustworthyContainerCommands.cacheVolumeName(1000, tmp, "sha256:bbb")
            val otherUid = TierETrustworthyContainerCommands.cacheVolumeName(1001, tmp, "sha256:aaa")
            assertTrue(first.startsWith("mazewall-tier-e-benchmark-cache-1000-"))
            assertFalse(first == second)
            assertFalse(first == otherUid)
        } finally {
            Files.deleteIfExists(tmp)
        }
    }
}
