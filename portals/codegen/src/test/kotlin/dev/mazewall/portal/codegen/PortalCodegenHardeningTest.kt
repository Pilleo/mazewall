package dev.mazewall.portal.codegen

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalGrantFrom
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Locale

class PortalCodegenHardeningTest {
    interface NullableReadFdService {
        fun read(fd: Capability.ReadFd?): Int
    }

    interface TooManyFdsService {
        fun readMany(
            f1: Capability.ReadFd,
            f2: Capability.ReadFd,
            f3: Capability.ReadFd,
            f4: Capability.ReadFd,
            f5: Capability.ReadFd,
            f6: Capability.ReadFd,
            f7: Capability.ReadFd,
            f8: Capability.ReadFd,
            f9: Capability.ReadFd,
        ): Int
    }

    interface GrantRootAService {
        fun read(
            @PortalGrantFrom("alpha") fd: Capability.ReadFd,
        ): Int
    }

    interface GrantRootBService {
        fun read(
            @PortalGrantFrom("beta") fd: Capability.ReadFd,
        ): Int
    }

    interface TurkishGrantRootService {
        fun read(
            @PortalGrantFrom("input") fd: Capability.ReadFd,
        ): Int
    }

    data class MutableCollectionsDto(
        val items: MutableList<String>,
        val labels: MutableMap<String, Int>,
    )

    interface MutableDtoService {
        fun roundTrip(dto: MutableCollectionsDto): MutableCollectionsDto
    }

    @Test
    fun `schema rejects nullable ReadFd even without PortalGrantFrom`() {
        val failure =
            assertThrows(IllegalArgumentException::class.java) {
                PortalServiceSchema.compile(NullableReadFdService::class.java)
            }
        assertTrue(failure.message.orEmpty().contains("non-null"), failure.message)
    }

    @Test
    fun `schema rejects methods exceeding MAX_FDS ReadFd parameters`() {
        val failure =
            assertThrows(IllegalArgumentException::class.java) {
                PortalServiceSchema.compile(TooManyFdsService::class.java)
            }
        assertTrue(failure.message.orEmpty().contains("exceeding limit"), failure.message)
    }

    @Test
    fun `fingerprint distinguishes different PortalGrantFrom roots`() {
        val schemaA = PortalServiceSchema.compile(GrantRootAService::class.java)
        val schemaB = PortalServiceSchema.compile(GrantRootBService::class.java)
        assertNotEquals(PortalWireSchema.fingerprint(schemaA), PortalWireSchema.fingerprint(schemaB))
    }

    @Test
    fun `decoder preserves MutableList and MutableMap on Kotlin DTO components`() {
        val files = PortalStubGenerator.generate(MutableDtoService::class.java)
        val combined = files.joinToString("\n") { it.toString() }
        assertTrue(".toMutableList()" in combined, combined)
        assertTrue("mutableMap(" in combined || ".toMutableMap()" in combined, combined)
    }

    @Test
    fun `grant root identifiers stay ASCII under Turkish locale`() {
        val previous = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            val stub =
                PortalStubGenerator
                    .generate(TurkishGrantRootService::class.java)
                    .single { it.name.endsWith("PortalStub") }
                    .toString()
            assertTrue("GRANT_ROOT_INPUT" in stub, stub)
            assertEquals("INPUT", "input".uppercase(Locale.ROOT))
        } finally {
            Locale.setDefault(previous)
        }
    }
}
