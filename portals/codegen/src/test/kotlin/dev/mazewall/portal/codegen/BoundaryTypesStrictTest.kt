package dev.mazewall.portal.codegen

import dev.mazewall.portal.codegen.testapi.RawListPojo
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class BoundaryTypesStrictTest {
    interface RawListService {
        fun echo(pojo: RawListPojo): RawListPojo
    }

    interface WildcardScalarService {
        fun echo(items: List<*>): Int
    }

    @Test
    fun `rejects raw List getter for parameterized List of String field`() {
        assertThrows<IllegalArgumentException> {
            PortalStubGenerator.generate(RawListService::class.java)
        }
    }

    @Test
    fun `rejects wildcard parameterized boundary type`() {
        assertThrows<IllegalArgumentException> {
            PortalStubGenerator.generate(WildcardScalarService::class.java)
        }
    }
}
