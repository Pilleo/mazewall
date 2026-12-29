@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf.tools

import io.mazewall.enforcer.api.execution.LiveCorridorBootstrap
import io.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import io.mazewall.profiler.compiler.LiveCorridorPlanExporter
import io.mazewall.profiler.compiler.LiveCorridorVerifyResult
import io.mazewall.profiler.compiler.PinnedJarSpec
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.TimeUnit

internal data class CorridorSealCliRequest(
    val artifactsPath: Path,
    val planPath: Path,
    val approveReview: String,
    val targetMain: String,
    val targetAgent: Path,
    val probeAgent: Path,
    val outDir: Path?,
    val source: String,
    val targetArgs: List<String>,
    val witnesses: List<Pair<String, String>>,
    val dryRun: Boolean,
    val javaExecutable: Path?,
    val reviewFile: Path?,
)

internal object CorridorSealCommand {
    private const val MIN_APPROVE_PREFIX_LENGTH = 12
    private const val SHA256_HEX_LENGTH = 64
    private const val DEFAULT_SOURCE = "cli:corridor-seal"
    private const val DEFAULT_LIVE_DIR = "/etc/mazewall/live"
    private const val PROBE_DUMP_CLASS_INTERNAL = "io/mazewall/enforcer/api/execution/LiveCorridorProbeMain"
    private const val PROBE_MAIN_CLASS_BINARY = "io.mazewall.enforcer.api.execution.LiveCorridorProbeMain"
    private const val PROBE_TIMEOUT_SECONDS = 60L
    private const val TIMEOUT_EXIT_CODE = 124
    private const val ENFORCER_MODULE = "io.mazewall.enforcer"

    private val FORBIDDEN_JVM_ENV_VARS = listOf("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")

    fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
        stderr: PrintStream = System.err,
    ): Int {
        val request = parseArgs(args)
        val manifest = PinnedArtifactsManifest.load(request.artifactsPath)
        manifest.verifyFilesOnDisk()

        require(request.planPath.isAbsolute && Files.isRegularFile(request.planPath)) {
            "Corridor plan must be an existing absolute regular file: ${request.planPath}"
        }
        require(request.probeAgent.isAbsolute && Files.isRegularFile(request.probeAgent)) {
            "Probe agent must be an existing absolute regular file: ${request.probeAgent}"
        }

        val planBytes = Files.readAllBytes(request.planPath)
        val planJson = String(planBytes, StandardCharsets.UTF_8)
        val sidecar = CorridorPlanCommand.defaultSha256Sidecar(request.planPath)
        val expectedPlanSha =
            if (Files.isRegularFile(sidecar)) {
                CorridorPlanCommand.readExpectedSha256File(sidecar)
            } else {
                sha256Bytes(planBytes)
            }
        val pinJars = manifest.classPath.map { PinnedJarSpec(it.role, it.path, includeCanonicalPath = true) }
        val verifyPlan = LiveCorridorPlanExporter.verify(planJson, expectedPlanSha, pinJars)
        val reviewPath = request.reviewFile ?: CorridorPlanCommand.defaultReviewSidecar(request.planPath)
        return when (verifyPlan) {
            is LiveCorridorVerifyResult.Invalid -> {
                stderr.println("INVALID LiveCorridorPlan: ${verifyPlan.reason}")
                2
            }
            is LiveCorridorVerifyResult.Valid ->
                when (val receipt = CorridorPlanCommand.verifyReviewReceipt(planBytes, reviewPath)) {
                    is ReviewReceiptVerification.Invalid -> {
                        stderr.println("INVALID review receipt: ${receipt.reason}")
                        2
                    }
                    is ReviewReceiptVerification.Valid ->
                        if (!receipt.reviewSha256.startsWith(request.approveReview)) {
                            stderr.println(
                                "REVIEW APPROVAL MISMATCH: --approve-review=${request.approveReview} " +
                                    "does not match review_sha256=${receipt.reviewSha256}",
                            )
                            2
                        } else {
                            sealOrDryRun(manifest, request, expectedPlanSha, receipt.reviewSha256, stdout, stderr)
                        }
                }
        }
    }

    private fun sealOrDryRun(
        manifest: PinnedArtifactsManifest,
        request: CorridorSealCliRequest,
        expectedPlanSha: String,
        reviewSha: String,
        stdout: PrintStream,
        stderr: PrintStream,
    ): Int {
        val effectiveOutDir = request.outDir ?: manifest.liveDir ?: Path.of(DEFAULT_LIVE_DIR)
        val effectiveLiveDir = manifest.liveDir ?: effectiveOutDir
        val specText =
            LiveCorridorBootstrap.renderProbeSpec(
                manifest = manifest,
                targetAgent = request.targetAgent,
                source = request.source,
                dumpClass = PROBE_DUMP_CLASS_INTERNAL,
                targetMain = request.targetMain,
                targetArgs = request.targetArgs,
                witnesses = request.witnesses,
                outDir = effectiveOutDir,
            )
        val javaExe = request.javaExecutable ?: Path.of(System.getProperty("java.home"), "bin", "java")
        val launchCommand = buildProductionLaunchCommand(javaExe, manifest, request, effectiveLiveDir)

        if (request.dryRun) {
            stdout.println("=== DRY RUN: spec.conf ===")
            stdout.print(specText)
            stdout.println("=== CANONICAL PRODUCTION LAUNCH COMMAND ===")
            stdout.println(launchCommand.joinToString(" "))
            return 0
        }

        Files.createDirectories(effectiveOutDir)
        val specPath = effectiveOutDir.resolve("spec.conf")
        writeSpecAtomic(specPath, specText)
        val probeExit = runProbeJvm(javaExe, request.probeAgent, specPath, manifest, stderr)
        return if (probeExit != 0) {
            stderr.println("corridor-seal probe JVM failed with exit code $probeExit")
            probeExit
        } else {
            stdout.println("SEALED live_dir=$effectiveOutDir plan_sha256=$expectedPlanSha review_sha256=$reviewSha")
            stdout.println("=== CANONICAL PRODUCTION LAUNCH COMMAND ===")
            stdout.println(launchCommand.joinToString(" "))
            0
        }
    }

    internal fun parseArgs(args: List<String>): CorridorSealCliRequest {
        val singleValues = LinkedHashMap<String, String>()
        val targetArgs = ArrayList<String>()
        val witnesses = ArrayList<Pair<String, String>>()
        var dryRun = false
        var index = 0
        while (index < args.size) {
            when (val flag = args[index]) {
                "--dry-run" -> {
                    require(!dryRun) { "duplicate corridor-seal option: --dry-run" }
                    dryRun = true
                    index++
                }
                "--target-arg" -> {
                    require(index + 1 < args.size) { "missing value for --target-arg" }
                    targetArgs.add(args[index + 1])
                    index += 2
                }
                "--witness" -> {
                    require(index + 1 < args.size) { "missing value for --witness" }
                    witnesses.add(parseWitness(args[index + 1]))
                    index += 2
                }
                "--artifacts", "--plan", "--approve-review", "--target-main", "--target-agent",
                "--probe-agent", "--out-dir", "--source", "--java", "--review-file",
                -> {
                    require(index + 1 < args.size) { "missing value for $flag" }
                    require(singleValues.put(flag, args[index + 1]) == null) { "duplicate corridor-seal option: $flag" }
                    index += 2
                }
                else -> throw IllegalArgumentException("unknown corridor-seal option: $flag")
            }
        }
        val artifactsPath = Path.of(requireNotNull(singleValues["--artifacts"]) { "corridor-seal requires --artifacts" })
        val planPath = Path.of(requireNotNull(singleValues["--plan"]) { "corridor-seal requires --plan" })
        val approveReview = requireNotNull(singleValues["--approve-review"]) { "corridor-seal requires --approve-review" }
        val targetMain = requireNotNull(singleValues["--target-main"]) { "corridor-seal requires --target-main" }
        val targetAgent = Path.of(requireNotNull(singleValues["--target-agent"]) { "corridor-seal requires --target-agent" })
        val probeAgent = Path.of(requireNotNull(singleValues["--probe-agent"]) { "corridor-seal requires --probe-agent" })
        val outDir = singleValues["--out-dir"]?.let(Path::of)
        val javaExecutable = singleValues["--java"]?.let(Path::of)
        val reviewFile = singleValues["--review-file"]?.let(Path::of)

        require(artifactsPath.isAbsolute) { "corridor-seal --artifacts must be absolute: $artifactsPath" }
        require(planPath.isAbsolute) { "corridor-seal --plan must be absolute: $planPath" }
        require(targetAgent.isAbsolute) { "corridor-seal --target-agent must be absolute: $targetAgent" }
        require(probeAgent.isAbsolute) { "corridor-seal --probe-agent must be absolute: $probeAgent" }
        outDir?.let { require(it.isAbsolute) { "corridor-seal --out-dir must be absolute: $it" } }
        javaExecutable?.let { require(it.isAbsolute) { "corridor-seal --java must be absolute: $it" } }
        reviewFile?.let { require(it.isAbsolute) { "corridor-seal --review-file must be absolute: $it" } }
        require(isValidApprovalPrefix(approveReview)) {
            "corridor-seal --approve-review must be $MIN_APPROVE_PREFIX_LENGTH..$SHA256_HEX_LENGTH lowercase hex characters"
        }
        require(targetMain.isNotBlank()) { "corridor-seal --target-main must not be blank" }

        return CorridorSealCliRequest(
            artifactsPath = artifactsPath,
            planPath = planPath,
            approveReview = approveReview,
            targetMain = targetMain,
            targetAgent = targetAgent,
            probeAgent = probeAgent,
            outDir = outDir,
            source = singleValues["--source"] ?: DEFAULT_SOURCE,
            targetArgs = targetArgs,
            witnesses = witnesses,
            dryRun = dryRun,
            javaExecutable = javaExecutable,
            reviewFile = reviewFile,
        )
    }

    private fun parseWitness(raw: String): Pair<String, String> {
        val eq = raw.indexOf('=')
        require(eq > 0 && eq < raw.lastIndex) { "corridor-seal --witness must be <class=role>: $raw" }
        val cls = raw.substring(0, eq)
        val role = raw.substring(eq + 1)
        require(cls.isNotBlank() && role.isNotBlank()) { "corridor-seal --witness class and role must not be blank: $raw" }
        return cls to role
    }

    private fun isValidApprovalPrefix(value: String): Boolean =
        value.length in MIN_APPROVE_PREFIX_LENGTH..SHA256_HEX_LENGTH &&
            value.all { ch -> ch in '0'..'9' || ch in 'a'..'f' }

    private fun buildProductionLaunchCommand(
        javaExe: Path,
        manifest: PinnedArtifactsManifest,
        request: CorridorSealCliRequest,
        liveDir: Path,
    ): List<String> =
        buildList {
            add(javaExe.toString())
            add("-agentpath:${request.targetAgent}=live-stack=only,live-dir=$liveDir")
            if (manifest.modulePath.isNotEmpty()) {
                add("--module-path")
                add(manifest.modulePath.joinToString(":") { it.path.toString() })
                add("--add-modules")
                add(ENFORCER_MODULE)
            }
            add("-cp")
            add(manifest.classPath.joinToString(":") { it.path.toString() })
            add(request.targetMain)
            addAll(request.targetArgs)
        }

    private fun runProbeJvm(
        javaExe: Path,
        probeAgent: Path,
        specPath: Path,
        manifest: PinnedArtifactsManifest,
        stderr: PrintStream,
    ): Int {
        val command =
            buildList {
                add(javaExe.toString())
                add("-agentpath:$probeAgent=$specPath")
                if (manifest.modulePath.isNotEmpty()) {
                    add("--module-path")
                    add(manifest.modulePath.joinToString(":") { it.path.toString() })
                    add("--add-modules")
                    add(ENFORCER_MODULE)
                }
                add("-cp")
                add(manifest.classPath.joinToString(":") { it.path.toString() })
                add(PROBE_MAIN_CLASS_BINARY)
            }
        val builder = ProcessBuilder(command).redirectErrorStream(false)
        for (envVar in FORBIDDEN_JVM_ENV_VARS) {
            builder.environment().remove(envVar)
        }
        val process = builder.start()
        return try {
            val finished = process.waitFor(PROBE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            if (!finished) {
                stderr.println("corridor-seal probe JVM timed out after ${PROBE_TIMEOUT_SECONDS}s")
                process.destroyForcibly()
                TIMEOUT_EXIT_CODE
            } else {
                val errOutput = String(process.errorStream.readAllBytes(), StandardCharsets.UTF_8)
                if (errOutput.isNotBlank()) stderr.print(errOutput)
                process.exitValue()
            }
        } catch (interrupted: InterruptedException) {
            process.destroyForcibly()
            Thread.currentThread().interrupt()
            throw interrupted
        } finally {
            if (process.isAlive) {
                process.destroyForcibly()
            }
        }
    }

    private fun writeSpecAtomic(
        output: Path,
        specText: String,
    ) {
        val parent = requireNotNull(output.parent) { "spec.conf output must have a parent directory: $output" }
        val temporary = Files.createTempFile(parent, ".spec-", ".conf")
        var moved = false
        try {
            Files.writeString(temporary, specText)
            Files.move(temporary, output, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            moved = true
        } finally {
            if (!moved) Files.deleteIfExists(temporary)
        }
    }

    private fun sha256Bytes(bytes: ByteArray): String {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
    }
}
