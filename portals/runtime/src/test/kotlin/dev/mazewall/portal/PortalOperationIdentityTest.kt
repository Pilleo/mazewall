package dev.mazewall.portal

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import kotlin.test.assertFailsWith

@OptIn(MazewallInternal::class)
class PortalOperationIdentityTest {
    private interface Overloaded {
        fun lookup(key: String): String

        fun lookup(key: Int): String
    }

    private val contract = Overloaded::class.java
    private val manifest = PortalServiceManifest(
        PortalServiceId("overloaded"),
        contract.name,
        "fixture.Implementation",
        "fixture.Dispatcher",
        "schema-a",
        "group",
        PortalInstanceMode.STATELESS,
        "portal-compute",
        "worker",
    )

    @Test
    fun `operation requires both the schema and the exact overload identity`() {
        val stringSignature = "lookup#java.lang.String"
        val intSignature = "lookup#int"
        val stringId = wireId(stringSignature)
        operation(stringSignature, stringId).validate(manifest)
        assertFailsWith<IllegalArgumentException> { operation(intSignature, stringId).validate(manifest) }
        assertFailsWith<IllegalArgumentException> { operation(stringSignature, stringId).validate(manifest.copy(schemaId = "schema-b")) }
        val unknown = "notInContract#int"
        assertFailsWith<IllegalArgumentException> { operation(unknown, wireId(unknown)).validate(manifest) }
    }

    private fun operation(
        signature: String,
        id: Int,
    ): PortalOperation<Overloaded, String, String> =
        PortalOperation(contract, signature, manifest.schemaId, PortalMethod.Generated(id), { _, _ -> error("must not encode") }, { error("must not decode") })

    private fun wireId(signature: String): Int = (("${contract.name}#$signature".hashCode() and Int.MAX_VALUE) % 1_000_000_000) + 1_000
}
