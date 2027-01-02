@file:OptIn(MazewallExperimental::class)
@file:JvmName("SbobAndPortalKernelTestingExample")

package demo

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.portal.Capability
import dev.mazewall.portal.testing.PortalLoopbackHarness
import dev.mazewall.sbob.core.AttributionRoot
import dev.mazewall.sbob.core.AttributionRootKind
import dev.mazewall.sbob.core.SinkOriginKind
import dev.mazewall.sbob.core.SinkReachabilityWindow
import dev.mazewall.sbob.core.SinkSite
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteTier
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.portals.api.PortalKernelHound
import dev.mazewall.kernelhound.sbob.api.SbobEscapeAssertionError
import dev.mazewall.kernelhound.sbob.api.SbobKernelHound
import java.io.IOException
import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Comparator

private const val AT_FDCWD = -100
private const val O_RDONLY = 0
private const val ALLOWED_PAYLOAD = "modeled-payload"
private const val ESCAPE_PAYLOAD = "unmodeled-ffm-escape"
private const val PORTAL_DOC_PAYLOAD = "portal-document-payload"
private const val AMBIENT_SECRET_PAYLOAD = "ambient-sibling-secret"
private const val MODELED_SITE_ID = "site-modeled-read"
private const val DEMO_CLASS_INTERNAL = "demo/SbobAndPortalKernelTestingExample"
private val DEMO_MANIFEST_DIGEST: String = "c".repeat(64)

internal data class SbobAndPortalDemoOutcome(
    val sbobCleanCoveragePercent: Double,
    val sbobEscapeSyscall: String,
    val sbobEscapeHasFrozenStack: Boolean,
    val sbobEscapeCoveragePercent: Double,
    val portalCleanPayload: String,
    val portalHostsViolationRules: Set<ViolationRule>,
    val portalSiblingViolationRules: Set<ViolationRule>,
)

/**
 * In-process Portal document parser contract exercised through [PortalLoopbackHarness].
 * Zero annotation processor is required for loopback capability pre-flight verification.
 */
public interface DocumentParserContract {
    public fun parseClean(grant: Capability.ReadFd): String

    public fun parseWithSwallowedHostsProbe(grant: Capability.ReadFd): String

    public fun parseWithSwallowedSiblingProbe(
        grant: Capability.ReadFd,
        siblingPath: String,
    ): String
}

internal class DocumentParserWorker : DocumentParserContract {
    override fun parseClean(grant: Capability.ReadFd): String = readCapabilityText(grant)

    override fun parseWithSwallowedHostsProbe(grant: Capability.ReadFd): String {
        val text = readCapabilityText(grant)
        try {
            val _ = Files.readString(Path.of("/etc/hosts"), StandardCharsets.UTF_8)
        } catch (_: IOException) {
            // Intentionally swallowed to prove the kernel boundary still fails closed.
        }
        return text
    }

    override fun parseWithSwallowedSiblingProbe(
        grant: Capability.ReadFd,
        siblingPath: String,
    ): String {
        val text = readCapabilityText(grant)
        try {
            val _ = Files.readString(Path.of(siblingPath), StandardCharsets.UTF_8)
        } catch (_: IOException) {
            // Intentionally swallowed to prove the kernel boundary still fails closed.
        }
        return text
    }

    private fun readCapabilityText(grant: Capability.ReadFd): String {
        val buffer = grant.asReadOnlyByteBuffer()
        val bytes = ByteArray(buffer.remaining())
        buffer.get(bytes)
        return String(bytes, StandardCharsets.UTF_8)
    }
}

private object PosixOpenAt {
    private val linker: Linker = Linker.nativeLinker()
    private val openAtHandle: MethodHandle =
        linker.downcallHandle(
            linker.defaultLookup().find("openat").orElseThrow(),
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.firstVariadicArg(3),
        )
    private val closeHandle: MethodHandle =
        linker.downcallHandle(
            linker.defaultLookup().find("close").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
        )

    fun openReadOnlyAndClose(path: Path) {
        Arena.ofConfined().use { arena ->
            val pathSegment = arena.allocateFrom(path.toString())
            val fd = openAtHandle.invokeExact(AT_FDCWD, pathSegment, O_RDONLY, 0) as Int
            check(fd >= 0) { "FFM openat($path) failed with rc=$fd" }
            val closeRc = closeHandle.invokeExact(fd) as Int
            check(closeRc == 0) { "FFM close($fd) failed with rc=$closeRc" }
        }
    }
}

internal fun readModeledFile(path: Path): String = Files.readString(path, StandardCharsets.UTF_8)

internal fun invokeUnwaivedFfmOpenAt(path: Path) {
    PosixOpenAt.openReadOnlyAndClose(path)
}

internal fun buildSampleSinkSiteManifest(): SinkSiteManifest {
    val modeledRead =
        SinkSite(
            id = MODELED_SITE_ID,
            tier = SinkSiteTier.APPLICATION,
            callerMethod = "$DEMO_CLASS_INTERNAL#readModeledFile(Ljava/nio/file/Path;)Ljava/lang/String;",
            sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;Ljava/nio/charset/Charset;)Ljava/lang/String;",
            bytecodeIndex = 0,
            originKind = SinkOriginKind.JDK_CATALOG,
            originLabel = "Files.readString",
            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
            reachableFromRoots = listOf("root-sbob-demo"),
        )
    return SinkSiteManifest(
        jarName = "cli-demo-sbob.jar",
        profileName = "stage-09-3",
        canonicalContentSha256 = DEMO_MANIFEST_DIGEST,
        sinkSites = listOf(modeledRead),
        attributionRoots =
            listOf(
                AttributionRoot(
                    id = "root-sbob-demo",
                    method = "$DEMO_CLASS_INTERNAL#runSbobBlindSpotDemo()Ldemo/SbobBlindSpotResult;",
                    kind = AttributionRootKind.SBOB_SCOPE,
                    reachableSinkSiteIds = listOf(MODELED_SITE_ID),
                ),
            ),
    )
}

private data class SbobBlindSpotResult(
    val cleanCoveragePercent: Double,
    val escapeSyscall: String,
    val escapeHasFrozenStack: Boolean,
    val escapeCoveragePercent: Double,
)

private data class PortalEscapeResult(
    val cleanPayload: String,
    val hostsViolationRules: Set<ViolationRule>,
    val siblingViolationRules: Set<ViolationRule>,
)

/**
 * Runs Stage `09.3` (SBoB static blind-spot reconciliation and Portal capability pre-flight),
 * returning `null` when live Linux `seccomp_unotify` support is unavailable.
 */
internal fun runSbobAndPortalKernelTestingDemo(): SbobAndPortalDemoOutcome? {
    if (!KernelHound.isUserNotifSupported()) {
        return null
    }
    val sbob = runSbobBlindSpotDemo()
    val portal = runPortalWorkerEscapeDemo()
    return SbobAndPortalDemoOutcome(
        sbobCleanCoveragePercent = sbob.cleanCoveragePercent,
        sbobEscapeSyscall = sbob.escapeSyscall,
        sbobEscapeHasFrozenStack = sbob.escapeHasFrozenStack,
        sbobEscapeCoveragePercent = sbob.escapeCoveragePercent,
        portalCleanPayload = portal.cleanPayload,
        portalHostsViolationRules = portal.hostsViolationRules,
        portalSiblingViolationRules = portal.siblingViolationRules,
    )
}

private fun runSbobBlindSpotDemo(): SbobBlindSpotResult {
    val tempDir = Files.createTempDirectory("mazewall-demo-093-sbob-")
    try {
        val allowedFile = tempDir.resolve("allowed.txt")
        val escapeFile = tempDir.resolve("escape.txt")
        Files.writeString(allowedFile, ALLOWED_PAYLOAD, StandardCharsets.UTF_8)
        Files.writeString(escapeFile, ESCAPE_PAYLOAD, StandardCharsets.UTF_8)
        val manifest = buildSampleSinkSiteManifest()
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("demo-093-sbob-blind-spot")
                .diskPolicy(DiskPolicy.Unrestricted(allowFileBackedMmap = true))
                .orphanWindow(Duration.ZERO)
                .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
                .build()

        val clean =
            SbobKernelHound.captureAndReconcile(
                manifest = manifest,
                spec = spec,
                failOnOutOfModelEscape = true,
                minPrimaryCoveragePercent = 100.0,
            ) {
                readModeledFile(allowedFile)
            }
        check(!clean.skipped) { "Expected live Linux seccomp_unotify run for SBoB clean capture" }
        check(clean.value == ALLOWED_PAYLOAD) { "Unexpected modeled read payload: ${clean.value}" }
        val cleanReport = checkNotNull(clean.reconciliationReport) { "Missing reconciliation report" }
        check(cleanReport.outOfModelEscapes.isEmpty()) { "Unexpected escapes: ${cleanReport.toText()}" }

        val escapeErr =
            expectSbobEscape("unwaived FFM openat escape") {
                val _ =
                    SbobKernelHound.captureAndReconcile(
                        manifest = manifest,
                        spec = spec,
                        failOnOutOfModelEscape = true,
                        minPrimaryCoveragePercent = 0.0,
                    ) {
                        val _ = readModeledFile(allowedFile)
                        invokeUnwaivedFfmOpenAt(escapeFile)
                    }
            }
        val escape =
            escapeErr.report.outOfModelEscapes.firstOrNull { it.syscall == "openat" }
                ?: error("Expected openat OutOfModelEscape in ${escapeErr.message}")
        val hasFrozenStack =
            escape.rawStack.any { frame ->
                frame.className.contains("SbobAndPortalKernelTestingExample") ||
                    frame.className.contains("PosixOpenAt")
            }
        check(hasFrozenStack) { "Expected frozen Java stack frame in escape=${escape.rawStack}" }
        return SbobBlindSpotResult(
            cleanCoveragePercent = cleanReport.primaryObservedCoveragePercent,
            escapeSyscall = escape.syscall,
            escapeHasFrozenStack = hasFrozenStack,
            escapeCoveragePercent = escapeErr.report.primaryObservedCoveragePercent,
        )
    } finally {
        deleteTree(tempDir)
    }
}

private fun runPortalWorkerEscapeDemo(): PortalEscapeResult {
    val tempDir = Files.createTempDirectory("mazewall-demo-093-portal-")
    try {
        val grantedFile = tempDir.resolve("document.txt")
        val ambientSibling = tempDir.resolve("ambient-secret.txt")
        Files.writeString(grantedFile, PORTAL_DOC_PAYLOAD, StandardCharsets.UTF_8)
        Files.writeString(ambientSibling, AMBIENT_SECRET_PAYLOAD, StandardCharsets.UTF_8)
        PortalLoopbackHarness.open(DocumentParserContract::class.java, DocumentParserWorker()).use { harness ->
            harness.openReadOnly(grantedFile).use { grant ->
                val cleanPayload =
                    PortalKernelHound.assertWorkerIoBoundaryValue(
                        harness = harness,
                        grantedCapabilities = listOf(grant),
                        configure = { val _ = it.orphanWindow(Duration.ZERO) },
                    ) {
                        harness.service.parseClean(grant)
                    } ?: error("Expected live Linux seccomp_unotify support for Portal clean run")
                check(cleanPayload == PORTAL_DOC_PAYLOAD) { "Unexpected portal payload: $cleanPayload" }

                val hostsErr =
                    expectMazewallViolation("Portal worker swallowed /etc/hosts probe") {
                        val _ =
                            PortalKernelHound.assertWorkerIoBoundaryValue(
                                harness = harness,
                                grantedCapabilities = listOf(grant),
                                configure = { val _ = it.orphanWindow(Duration.ZERO) },
                            ) {
                                harness.service.parseWithSwallowedHostsProbe(grant)
                            }
                    }
                val hostsRules = hostsErr.violations.map { it.rule }.toSet()
                check(ViolationRule.FORBID_DNS_LOOKUP in hostsRules) {
                    "Expected FORBID_DNS_LOOKUP for /etc/hosts probe, got ${hostsErr.message}"
                }

                val siblingErr =
                    expectMazewallViolation("Portal worker swallowed ambient sibling probe") {
                        val _ =
                            PortalKernelHound.assertWorkerIoBoundaryValue(
                                harness = harness,
                                grantedCapabilities = listOf(grant),
                                configure = { val _ = it.orphanWindow(Duration.ZERO) },
                            ) {
                                harness.service.parseWithSwallowedSiblingProbe(grant, ambientSibling.toString())
                            }
                    }
                val siblingRules = siblingErr.violations.map { it.rule }.toSet()
                check(ViolationRule.FORBID_DISK_IO in siblingRules) {
                    "Expected FORBID_DISK_IO for ambient sibling probe, got ${siblingErr.message}"
                }
                return PortalEscapeResult(
                    cleanPayload = cleanPayload,
                    hostsViolationRules = hostsRules,
                    siblingViolationRules = siblingRules,
                )
            }
        }
    } finally {
        deleteTree(tempDir)
    }
}

private fun expectSbobEscape(
    description: String,
    block: () -> Unit,
): SbobEscapeAssertionError {
    try {
        block()
    } catch (err: SbobEscapeAssertionError) {
        return err
    }
    error("Expected SbobEscapeAssertionError for $description")
}

private fun expectMazewallViolation(
    description: String,
    block: () -> Unit,
): MazewallAssertionError {
    try {
        block()
    } catch (err: MazewallAssertionError) {
        return err
    }
    error("Expected MazewallAssertionError for $description")
}

private fun deleteTree(root: Path) {
    if (!Files.exists(root)) return
    Files.walk(root).use { stream ->
        stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

/**
 * CLI showcase for Stage `09.3`:
 * - Demo A: [SbobKernelHound.captureAndReconcile] catching an unwaived FFM `openat` blind spot.
 * - Demo B: [PortalKernelHound.assertWorkerIoBoundary] catching swallowed-`IOException` escapes.
 */
public fun main() {
    val outcome =
        try {
            runSbobAndPortalKernelTestingDemo()
        } finally {
            KernelHound.shutdown()
        }
    if (outcome == null) {
        println(
            "SKIPPED: Linux x86_64/aarch64 seccomp_unotify, SECCOMP_FILTER_FLAG_TSYNC, Landlock ABI v1+, " +
                "or glibc posix_spawn_file_actions_addchdir_np support is unavailable on this platform",
        )
        return
    }
    println(
        "A. SBOB BLIND-SPOT PROOF: cleanCoverage=${outcome.sbobCleanCoveragePercent}%, " +
            "escapeSyscall=${outcome.sbobEscapeSyscall}, frozenStack=${outcome.sbobEscapeHasFrozenStack}, " +
            "escapeCoverage=${outcome.sbobEscapeCoveragePercent}%",
    )
    println(
        "B. PORTAL WORKER ESCAPE PROOF: cleanRead='${outcome.portalCleanPayload}', " +
            "hostsRules=${outcome.portalHostsViolationRules}, siblingRules=${outcome.portalSiblingViolationRules}",
    )
    println("CLEANUP: KernelHound transitioned to pass-through; temp fixtures removed")
}
