package dev.mazewall.portal

import dev.mazewall.portal.spi.PortalGrantIssuer
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PortalGrantRootsTest {
    @Test
    fun `roots are validated once and selected only by their startup id`() {
        val root = Files.createTempDirectory("portal-grant-root-")
        try {
            val configured = PortalGrantRoots.of(PortalGrantRoot(PortalGrantRootId("config"), root))
            assertEquals(root.toRealPath(), configured.directory(PortalGrantRootId("config")))

            val broker = ProcessBroker(grantRoots = configured)
            assertFailsWith<IllegalArgumentException> {
                broker.openReadOnly(PortalGrantRootId("unknown"), "settings.conf")
            }
        } finally {
            Files.deleteIfExists(root)
        }
    }

    @Test
    fun `grant root rejects a non-directory at startup`() {
        val file = Files.createTempFile("portal-grant-root-", ".txt")
        try {
            assertFailsWith<IllegalArgumentException> {
                PortalGrantRoots.of(PortalGrantRoot(PortalGrantRootId("file"), file))
            }
        } finally {
            Files.deleteIfExists(file)
        }
    }

    @Test
    fun `broker rejects directory grants and every grant after close`() {
        val root = Files.createTempDirectory("portal-grant-root-")
        val rootId = PortalGrantRootId("config")
        val broker = ProcessBroker(grantRoots = PortalGrantRoots.of(PortalGrantRoot(rootId, root)))
        try {
            assertFailsWith<IllegalArgumentException> {
                broker.openReadOnly(rootId, ".")
            }

            broker.close()
            assertFailsWith<IllegalStateException> {
                broker.openReadOnly(rootId, "settings.conf")
            }
        } finally {
            broker.close()
            Files.deleteIfExists(root)
        }
    }

    @Test
    fun `validates scoped roots recipients duplicate ids and provenance`() {
        assertFailsWith<IllegalArgumentException> { PortalGrantRootId("") }
        assertFailsWith<IllegalArgumentException> { PortalGrantRootId("bad id") }
        val root = Files.createTempDirectory("portal-grant-scoped-")
        try {
            val rootId = PortalGrantRootId("config")
            val otherRootId = PortalGrantRootId("other")
            val svcA = PortalServiceId("svc.a")
            val svcB = PortalServiceId("svc.b")
            val grantRoot = PortalGrantRoot(rootId, root)
            assertFailsWith<IllegalArgumentException> {
                PortalGrantRoots.of(grantRoot, grantRoot)
            }
            assertFailsWith<IllegalArgumentException> {
                PortalGrantRoots.scoped(listOf(grantRoot), listOf(PortalGrantRecipient(otherRootId, svcA)))
            }
            val empty = PortalGrantRoots.empty()
            assertEquals(true, empty.isEmpty)
            assertEquals(false, empty.isScoped)
            val issuer = PortalGrantIssuer()
            val unscoped = PortalGrantRoots.of(grantRoot)
            assertEquals(false, unscoped.isEmpty)
            assertEquals(false, unscoped.isScoped)
            assertEquals(null, unscoped.provenance(issuer, rootId, svcA).recipient)
            val scoped = PortalGrantRoots.scoped(listOf(grantRoot), listOf(PortalGrantRecipient(rootId, svcA)))
            assertEquals(true, scoped.isScoped)
            assertEquals(svcA, scoped.provenance(issuer, rootId, svcA).recipient)
            assertFailsWith<IllegalArgumentException> {
                scoped.provenance(issuer, rootId, svcB)
            }
            val manifestA =
                PortalServiceManifest(
                    svcA,
                    "fixture.Service",
                    "fixture.Impl",
                    "fixture.Dispatcher",
                    "schema",
                    "group",
                    PortalInstanceMode.STATELESS,
                    "baseline",
                    "artifact",
                )
            scoped.validateRecipients(listOf(manifestA))
            assertFailsWith<IllegalArgumentException> {
                scoped.validateRecipients(emptyList())
            }
            unscoped.validateRecipients(emptyList())
        } finally {
            Files.deleteIfExists(root)
        }
    }
}
