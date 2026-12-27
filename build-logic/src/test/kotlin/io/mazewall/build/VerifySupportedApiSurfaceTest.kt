package io.mazewall.build

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class VerifySupportedApiSurfaceTest {
    private fun cleanPlatformSnapshot(): ApiSnapshotInput =
        ApiSnapshotInput(
            relativePath = SupportedApiSurfacePolicy.PLATFORM_SNAPSHOT_RELATIVE_PATH,
            displayLabel = "platform.api",
            content = "public final class io/mazewall/platform/syscall/Syscall {}\n",
        )

    private fun cleanModuleSnapshots(): List<ApiSnapshotInput> =
        listOf(
            ApiSnapshotInput(
                relativePath = "enforcer/api/enforcer.api",
                displayLabel = "enforcer.api",
                content = "public final class io/mazewall/enforcer/api/Policy {}\n",
            ),
            ApiSnapshotInput(
                relativePath = "profiler/api/profiler.api",
                displayLabel = "profiler.api",
                content =
                    """
                    public final class io/mazewall/profiler/api/Profiler {
                        public final fun profile (Lio/mazewall/platform/function/ThrowingRunnable;)V
                    }
                    """.trimIndent(),
            ),
            ApiSnapshotInput(
                relativePath = "portals/runtime/api/runtime.api",
                displayLabel = "runtime.api",
                content = "public final class io/mazewall/platform/process/JvmLaunchPreparation {}\n",
            ),
            ApiSnapshotInput(
                relativePath = "portals/codegen/api/codegen.api",
                displayLabel = "codegen.api",
                content = "public final class io/mazewall/portal/codegen/Gen {}\n",
            ),
            ApiSnapshotInput(
                relativePath = "portals/worker/api/worker.api",
                displayLabel = "worker.api",
                content = "public final class io/mazewall/portal/worker/Worker {}\n",
            ),
        )

    @Test
    fun `clean snapshots and portal launch preparation pass`() {
        val violations = SupportedApiSurfacePolicy.findViolations(cleanPlatformSnapshot(), cleanModuleSnapshots())
        assertEquals(emptyList<String>(), violations)
    }

    @Test
    fun `forbidden implementation packages and platform types are reported`() {
        val badPlatform =
            ApiSnapshotInput(
                relativePath = SupportedApiSurfacePolicy.PLATFORM_SNAPSHOT_RELATIVE_PATH,
                displayLabel = "platform.api",
                content = "public final class io/mazewall/ffi/Memory {}\n",
            )
        val badEnforcer =
            ApiSnapshotInput(
                relativePath = "enforcer/api/enforcer.api",
                displayLabel = "enforcer.api",
                content =
                    """
                    public final class io/mazewall/landlock/Ruleset {}
                    public final class io/mazewall/sbob/SbobProjector {}
                    public final class io/mazewall/platform/process/JvmLaunchPreparation {}
                    public final class io/mazewall/platform/syscall/Arch${'$'}Companion {}
                    """.trimIndent(),
            )
        val badProfiler =
            ApiSnapshotInput(
                relativePath = "profiler/api/profiler.api",
                displayLabel = "profiler.api",
                content =
                    """
                    public final class io/mazewall/profiler/tierE/daemon/TierEKotlinDaemonMain {}
                    public final class io/mazewall/profiler/tierE/SecretHelper {}
                    """.trimIndent(),
            )
        val badWorker =
            ApiSnapshotInput(
                relativePath = "portals/worker/api/worker.api",
                displayLabel = "worker.api",
                content = "public final class java/lang/foreign/MemorySegment {}\n",
            )

        val violations = SupportedApiSurfacePolicy.findViolations(badPlatform, listOf(badEnforcer, badProfiler, badWorker))
        assertTrue("platform.api exposes io/mazewall/ffi/" in violations)
        assertTrue("enforcer.api exposes io/mazewall/landlock/" in violations)
        assertTrue("enforcer.api exposes io/mazewall/sbob/" in violations)
        assertTrue("enforcer.api exposes unsupported platform type io/mazewall/platform/process/JvmLaunchPreparation" in violations)
        assertTrue("profiler.api exposes io/mazewall/profiler/tierE/" in violations)
        assertTrue("worker.api exposes java/lang/foreign/" in violations)
        assertTrue(violations.none { "Arch" in it })
    }

    @Test
    fun `portal runtime snapshot rejects wire spi and internal packages`() {
        val badRuntime =
            ApiSnapshotInput(
                relativePath = "portals/runtime/api/runtime.api",
                displayLabel = "runtime.api",
                content =
                    """
                    public final class io/mazewall/portal/wire/PortalCodec {}
                    public final class io/mazewall/portal/spi/PortalFrame {}
                    public final class io/mazewall/portal/internal/PortalServiceRegistry {}
                    """.trimIndent(),
            )
        val violations = SupportedApiSurfacePolicy.findViolations(cleanPlatformSnapshot(), listOf(badRuntime))
        assertTrue("runtime.api exposes io/mazewall/portal/wire/" in violations)
        assertTrue("runtime.api exposes io/mazewall/portal/spi/" in violations)
        assertTrue("runtime.api exposes io/mazewall/portal/internal/" in violations)
    }

    @Test
    fun `unknown snapshot path fails closed`() {
        val unknown =
            ApiSnapshotInput(
                relativePath = "unexpected/api/unexpected.api",
                displayLabel = "unexpected.api",
                content = "",
            )
        val violations = SupportedApiSurfacePolicy.findViolations(cleanPlatformSnapshot(), listOf(unknown))
        assertEquals(listOf("Unknown API snapshot 'unexpected/api/unexpected.api' has no forbidden-symbol policy"), violations)
    }

    @Test
    fun `newly discovered published module snapshot applies universal forbidden symbols`(
        @TempDir tempDir: Path,
    ) {
        Files.writeString(
            tempDir.resolve("settings.gradle.kts"),
            """
            include(":platform")
            include(":new:mod")
            include(":internal:unpub")
            """.trimIndent() + "\n",
        )
        Files.createDirectories(tempDir.resolve("platform/api"))
        Files.writeString(tempDir.resolve("platform/build.gradle.kts"), """id("mazewall.publishing-conventions")""")
        Files.writeString(tempDir.resolve("platform/api/platform.api"), "")

        Files.createDirectories(tempDir.resolve("new/mod/api"))
        Files.writeString(tempDir.resolve("new/mod/build.gradle.kts"), """id("mazewall.publishing-conventions")""")
        Files.writeString(tempDir.resolve("new/mod/api/mod.api"), "")

        Files.createDirectories(tempDir.resolve("internal/unpub/api"))
        Files.writeString(tempDir.resolve("internal/unpub/build.gradle.kts"), "")
        Files.writeString(tempDir.resolve("internal/unpub/api/unpub.api"), "")

        val discovered = SupportedApiSurfacePolicy.discoverModuleSnapshotRelativePaths(tempDir)
        assertEquals(listOf("new/mod/api/mod.api"), discovered)

        val cleanNew = ApiSnapshotInput("new/mod/api/mod.api", "mod.api", "public final class io/mazewall/mod/Api {}\n")
        assertEquals(emptyList<String>(), SupportedApiSurfacePolicy.findViolations(cleanPlatformSnapshot(), listOf(cleanNew), discovered.toSet()))

        val badNew =
            ApiSnapshotInput(
                "new/mod/api/mod.api",
                "mod.api",
                "public final class io/mazewall/ffi/Raw {}\npublic final class java/lang/foreign/Arena {}\n",
            )
        val violations = SupportedApiSurfacePolicy.findViolations(cleanPlatformSnapshot(), listOf(badNew), discovered.toSet())
        assertTrue("mod.api exposes io/mazewall/ffi/" in violations)
        assertTrue("mod.api exposes java/lang/foreign/" in violations)
    }
}
