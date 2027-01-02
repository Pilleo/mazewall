@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.api.execution.LiveCorridorAccess
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperTestData
import dev.mazewall.enforcer.internal.supervisor.ConfinedManifest
import dev.mazewall.enforcer.internal.supervisor.HelperAncestry
import dev.mazewall.enforcer.internal.supervisor.HelperCapability
import dev.mazewall.enforcer.internal.supervisor.HelperDescriptorIdentity
import dev.mazewall.enforcer.internal.supervisor.HelperObjectKind
import dev.mazewall.enforcer.internal.supervisor.HelperPurpose
import dev.mazewall.enforcer.internal.supervisor.ParsedLiveOpen
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.internal.CorridorCapability
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.internal.LiveWriteOpenPolicy
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LiveCorridorCapabilityScopingTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `isAllowedAppendOnlyWriteOpenFlags enforces O_WRONLY O_APPEND and rejects O_TRUNC and O_RDWR`() {
        val wronlyAppend = NativeConstants.O_WRONLY or NativeConstants.O_APPEND or NativeConstants.O_CREAT or NativeConstants.O_CLOEXEC
        assertTrue(LiveWriteOpenPolicy.isAllowedAppendOnlyWriteOpenFlags(wronlyAppend, Arch.AMD64))
        assertTrue(LiveWriteOpenPolicy.isAllowedAppendOnlyWriteOpenFlags(NativeConstants.O_WRONLY or NativeConstants.O_APPEND, Arch.AMD64))

        assertFalse(LiveWriteOpenPolicy.isAllowedAppendOnlyWriteOpenFlags(NativeConstants.O_WRONLY or NativeConstants.O_TRUNC, Arch.AMD64))
        assertFalse(
            LiveWriteOpenPolicy.isAllowedAppendOnlyWriteOpenFlags(
                NativeConstants.O_WRONLY or NativeConstants.O_APPEND or NativeConstants.O_TRUNC,
                Arch.AMD64,
            ),
        )
        assertFalse(LiveWriteOpenPolicy.isAllowedAppendOnlyWriteOpenFlags(NativeConstants.O_RDWR or NativeConstants.O_APPEND, Arch.AMD64))
        assertFalse(LiveWriteOpenPolicy.isAllowedAppendOnlyWriteOpenFlags(NativeConstants.O_WRONLY, Arch.AMD64))
        assertFalse(LiveWriteOpenPolicy.isAllowedAppendOnlyWriteOpenFlags(NativeConstants.O_RDONLY, Arch.AMD64))
    }

    @Test
    fun `suffixMatchesAnyPrefix distinguishes directory prefix from exact match and empty wildcard`() {
        assertTrue(LiveTaskAuthorizer.suffixMatchesAnyPrefix("anything/at/all.txt", emptyList()))
        assertTrue(LiveTaskAuthorizer.suffixMatchesAnyPrefix("logs/a.log", listOf("logs/")))
        assertTrue(LiveTaskAuthorizer.suffixMatchesAnyPrefix("logs/sub/a.log", listOf("logs/")))
        assertFalse(LiveTaskAuthorizer.suffixMatchesAnyPrefix("logs-evil/a.log", listOf("logs/")))
        assertFalse(LiveTaskAuthorizer.suffixMatchesAnyPrefix("logs", listOf("logs/")))

        assertTrue(LiveTaskAuthorizer.suffixMatchesAnyPrefix("cfg.json", listOf("cfg.json")))
        assertFalse(LiveTaskAuthorizer.suffixMatchesAnyPrefix("cfg.json.bak", listOf("cfg.json")))
        assertFalse(LiveTaskAuthorizer.suffixMatchesAnyPrefix("cfg.json/sub", listOf("cfg.json")))
    }

    @Test
    fun `resolveAuthorizedTarget prevents cross product escalation and blocks RuntimeSupport on prefixed READ`() {
        val readRoot = Files.createDirectories(tempDir.resolve("read-root")).toRealPath()
        val writeRoot = Files.createDirectories(tempDir.resolve("write-root")).toRealPath()
        val supportFile = Files.writeString(tempDir.resolve("support.jar"), "support").toRealPath()
        val supportDigest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(supportFile)))

        val native = LinuxNative.snapshot()
        val worker =
            WorkerPolicyBuilder
                .denyList()
                .allowFsRead(readRoot)
                .allowFsWrite(writeRoot)
                .allowFsRead(supportFile)
                .build()
        val policy = CanonicalPolicyArtifact.worker(worker)
        val resources = PreparedResourceSet.capture(policy.definition, native)
        try {
            val ancestry = HelperSecurityObservation().observeAncestry(Pid(ProcessHandle.current().pid().toInt()), native.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap).ancestry
            val binding =
                HelperBinding(
                    Pid(ProcessHandle.current().pid().toInt()),
                    1L,
                    1L,
                    resources.generation,
                    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(policy.toJson().toByteArray(Charsets.UTF_8))),
                )
            val plan =
                PreparedHelperReadPlan.capture(
                    policy = policy,
                    resources = resources,
                    binding = binding,
                    support = listOf(ReviewedHelperSupport(supportFile, supportDigest)),
                    lifetime = HelperSupportLifetime.NoWriters,
                    native = native,
                    ancestry = ancestry,
                    allowWriteTruncate = false,
                )
            try {
                val writeCap = plan.manifest.capabilities.last()
                assertEquals(HelperPurpose.ApplicationWrite, writeCap.purpose)
                assertFalse(writeCap.allowWriteTruncate)

                val readOpen = ParsedLiveOpen(Syscall.OPEN, 0x1000L, NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC, 0)
                val writeTruncOpen = ParsedLiveOpen(Syscall.OPEN, 0x1000L, NativeConstants.O_WRONLY or NativeConstants.O_CREAT or NativeConstants.O_TRUNC, 0x1A4)
                val writeAppendOpen = ParsedLiveOpen(Syscall.OPEN, 0x1000L, NativeConstants.O_WRONLY or NativeConstants.O_CREAT or NativeConstants.O_APPEND, 0x1A4)

                val prefixedReadAndWrite =
                    listOf(
                        CorridorCapability(LiveCorridorAccess.READ, listOf("templates/")),
                        CorridorCapability(LiveCorridorAccess.WRITE, listOf("out/")),
                    )
                // Prefixed READ allows templates/, denies secrets/, denies templates-evil/, denies RuntimeSupport
                assertNotNull(LiveTaskAuthorizer.resolveAuthorizedTarget(readOpen, readRoot.resolve("templates/ok.txt").toString(), prefixedReadAndWrite, plan))
                assertNull(LiveTaskAuthorizer.resolveAuthorizedTarget(readOpen, readRoot.resolve("secrets/secret.txt").toString(), prefixedReadAndWrite, plan))
                assertNull(LiveTaskAuthorizer.resolveAuthorizedTarget(readOpen, readRoot.resolve("templates-evil/x.txt").toString(), prefixedReadAndWrite, plan))
                assertNull(LiveTaskAuthorizer.resolveAuthorizedTarget(readOpen, supportFile.toString(), prefixedReadAndWrite, plan))

                // Unprefixed READ allows RuntimeSupport
                val unprefixedRead = listOf(CorridorCapability(LiveCorridorAccess.READ, emptyList()))
                val supportTarget = LiveTaskAuthorizer.resolveAuthorizedTarget(readOpen, supportFile.toString(), unprefixedRead, plan)
                assertNotNull(supportTarget)
                assertEquals(HelperPurpose.RuntimeSupport, supportTarget.purpose)

                // No cross-product between READ["templates/"] and WRITE["out/"]
                assertNull(LiveTaskAuthorizer.resolveAuthorizedTarget(writeTruncOpen, writeRoot.resolve("templates/x.txt").toString(), prefixedReadAndWrite, plan))
                assertNotNull(LiveTaskAuthorizer.resolveAuthorizedTarget(writeTruncOpen, writeRoot.resolve("out/x.txt").toString(), prefixedReadAndWrite, plan))

                // APPEND_ONLY["logs/"] allows O_WRONLY | O_APPEND in logs/, rejects O_TRUNC and outside logs/
                val appendOnlyLogs = listOf(CorridorCapability(LiveCorridorAccess.APPEND_ONLY, listOf("logs/")))
                assertNotNull(LiveTaskAuthorizer.resolveAuthorizedTarget(writeAppendOpen, writeRoot.resolve("logs/app.log").toString(), appendOnlyLogs, plan))
                assertNull(LiveTaskAuthorizer.resolveAuthorizedTarget(writeTruncOpen, writeRoot.resolve("logs/app.log").toString(), appendOnlyLogs, plan))
                assertNull(LiveTaskAuthorizer.resolveAuthorizedTarget(writeAppendOpen, writeRoot.resolve("other/app.log").toString(), appendOnlyLogs, plan))
            } finally {
                plan.retire()
            }
        } finally {
            resources.retire()
        }
    }

    @Test
    fun `ConfinedHelperProtocol round trips allowWriteTruncate flag in Setup manifest and rejects invalid values`() {
        val ancestry = HelperAncestry.parse(ConfinedHelperTestData.ancestry)
        val appWriteTrunc =
            HelperCapability(2, HelperPurpose.ApplicationWrite, HelperDescriptorIdentity("(dev=1,ino=9)", 3, HelperObjectKind.Directory), ConfinedHelperTestData.zero, allowWriteTruncate = true)
        val appWriteNoTrunc = appWriteTrunc.copy(allowWriteTruncate = false)

        val mTrunc = ConfinedManifest.create(ConfinedHelperTestData.owner, ancestry, ConfinedHelperTestData.capabilities + appWriteTrunc)
        val mNoTrunc = ConfinedManifest.create(ConfinedHelperTestData.owner, ancestry, ConfinedHelperTestData.capabilities + appWriteNoTrunc)
        assertNotEquals(mTrunc.binding.manifestDigest, mNoTrunc.binding.manifestDigest)

        val encoded = ConfinedHelperProtocol.encode(ConfinedHelperProtocol.Frame.Setup(mNoTrunc, ConfinedHelperTestData.deadline))
        val decoded = ConfinedHelperProtocol.decode(encoded) as ConfinedHelperProtocol.Frame.Setup
        assertFalse(
            decoded.manifest.capabilities
                .last()
                .allowWriteTruncate,
        )
        assertContentEquals(encoded, ConfinedHelperProtocol.encode(decoded))

        // Corrupt trailing allowWriteTruncate flag byte (must be 0 or 1)
        val badFlag = encoded.copyOf().also { it[it.lastIndex] = 2 }
        assertFailsWith<IllegalArgumentException> { ConfinedHelperProtocol.decode(badFlag) }

        // allowWriteTruncate=false rejected on non-ApplicationWrite capabilities
        assertFailsWith<IllegalArgumentException> {
            HelperCapability(0, HelperPurpose.Application, HelperDescriptorIdentity("(dev=1,ino=2)", 3, HelperObjectKind.Directory), ConfinedHelperTestData.zero, allowWriteTruncate = false)
        }
        assertFailsWith<IllegalArgumentException> {
            HelperCapability(1, HelperPurpose.RuntimeSupport, HelperDescriptorIdentity("(dev=1,ino=4)", 3, HelperObjectKind.Regular), "33".repeat(32), allowWriteTruncate = false)
        }
    }
}
