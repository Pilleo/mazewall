package dev.mazewall.portal

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.portal.internal.Portal
import dev.mazewall.portal.wire.PortalGeneratedContract
import dev.mazewall.portal.wire.PortalWireBroker
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class PortalCreateTest {
    interface MissingGuest {
        fun echo(text: String): String
    }

    @Test
    fun `create fails closed when stub class is missing and does not load Impl`() {
        val broker = ProcessBroker()
        val ex =
            assertThrows(PortalCallException::class.java) {
                Portal.create(MissingGuest::class.java, "schema") { broker }
            }
        broker.close()
        val msg = ex.message ?: ""
        assertTrue(msg.contains("Missing generated portal stub"))
        assertTrue(msg.contains("never loaded"))
        assertTrue(!msg.contains("MissingGuestImpl") || msg.contains("never loaded"))
    }

    @Test
    fun `generated schema mismatch rejects before acquiring a broker`() {
        val failure = assertThrows(IllegalArgumentException::class.java) {
            Portal.create(IdentifiedGuest::class.java, "different-schema") { error("must not acquire a broker") }
        }
        assertTrue(failure.message.orEmpty().contains("schema does not match"))
    }

    @Test
    fun `missing generated contract annotation fails closed before acquiring a broker`() {
        val failure = assertThrows(IllegalArgumentException::class.java) {
            Portal.create(UnannotatedGuest::class.java, "stub-schema") { error("must not acquire a broker") }
        }
        assertTrue(failure.message.orEmpty().contains("missing @PortalGeneratedContract"))
    }
}

interface IdentifiedGuest

@OptIn(MazewallInternal::class)
@PortalGeneratedContract("stub-schema")
class IdentifiedGuestPortalStub(
    val broker: PortalWireBroker,
) : IdentifiedGuest

interface UnannotatedGuest

class UnannotatedGuestPortalStub(
    val broker: PortalWireBroker,
) : UnannotatedGuest
