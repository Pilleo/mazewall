package dev.mazewall.build

import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class FriendAccessTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `resolveKernelLane accepts explicit valid lanes and rejects invalid values`() {
        for (lane in listOf("ALL", "BASELINE", "CONFINED")) {
            val dir = Files.createDirectories(tempDir.resolve("lane-$lane"))
            Files.writeString(dir.resolve("gradle.properties"), "mazewallKernelLane=$lane\n")
            val project = ProjectBuilder.builder().withProjectDir(dir.toFile()).build()
            assertEquals(lane, project.resolveKernelLane())
        }

        val invalidDir = Files.createDirectories(tempDir.resolve("lane-bogus"))
        Files.writeString(invalidDir.resolve("gradle.properties"), "mazewallKernelLane=BOGUS\n")
        val invalidProject = ProjectBuilder.builder().withProjectDir(invalidDir.toFile()).build()
        assertThrows(IllegalArgumentException::class.java) {
            invalidProject.resolveKernelLane()
        }
    }

    @Test
    fun `parseCapCheckpointRestore checks bit 40 cleanly across valid, absent, and malformed status text`() {
        val bit40 = (1uL shl 40).toString(16).padStart(16, '0')
        assertTrue(parseCapCheckpointRestore("Name:\tjava\nCapEff:\t$bit40\n"))
        assertTrue(parseCapCheckpointRestore("CapEff:\t000001ffffffffff\n"))
        assertFalse(parseCapCheckpointRestore("CapEff:\t000000ffffffffff\n"))
        assertFalse(parseCapCheckpointRestore("CapPrm:\t$bit40\n"))
        assertFalse(parseCapCheckpointRestore("CapEff:\tnot-hex\n"))
    }

    // SUPPRESSION-RATIONALE: [abi-compatibility] Verify deprecated grantFriendAccess guard rejects non-tier-e projects.
    @Test
    @Suppress("DEPRECATION")
    fun `grantFriendAccess rejects non-tier-e projects`() {
        val dir = Files.createDirectories(tempDir.resolve("non-tier-e"))
        val project = ProjectBuilder
            .builder()
            .withName("enforcer")
            .withProjectDir(dir.toFile())
            .build()
        assertThrows(IllegalArgumentException::class.java) {
            project.grantFriendAccess(setOf("main"), ":platform")
        }
    }
}
