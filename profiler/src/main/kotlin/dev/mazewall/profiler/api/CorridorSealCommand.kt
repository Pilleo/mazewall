@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.execution.LiveCorridorBootstrap
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.profiler.compiler.LiveCorridorPlanExporter
import dev.mazewall.profiler.compiler.LiveCorridorVerifyResult
import dev.mazewall.profiler.compiler.PinnedJarSpec
import dev.mazewall.profiler.internal.corridor.CorridorCliFiles
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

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
    val sha256File: Path? = null,
)

/**
 * Verifies a reviewed [LiveCorridorPlan] against pinned artifacts and seals a
 * live-corridor runtime bundle by invoking the probe JVM.
 */
@MazewallExperimental
public object CorridorSealCommand {
    private const val MIN_APPROVE_PREFIX_LENGTH = 12
    private const val SHA256_HEX_LENGTH = 64
    private const val MIN_MODULE_PATH_ENTRIES = 2
    private const val MAX_MODULE_PATH_ENTRIES = 512
    private const val MIN_CLASS_PATH_ENTRIES = 1
    private const val MAX_CLASS_PATH_ENTRIES = 512
    private const val MAX_PROCESS_ARGS = 128
    private const val MAX_PROBE_STDERR_BYTES = 256 * 1024
    private const val MAX_MANIFEST_BYTES = 1024 * 1024
    private const val MANIFEST_FILE_NAME = "distribution.v1"
    private const val MANIFEST_ARTIFACT_ROW_FIELDS = 8
    private const val MANIFEST_ROLE_FIELD = 2
    private const val MANIFEST_KIND_FIELD = 3
    private const val MANIFEST_SHA256_FIELD = 5
    private const val MANIFEST_DIGEST_FIELD = 6
    private const val CORRIDOR_PLAN_ROLE = "corridor_plan"
    private const val CORRIDOR_PLAN_KIND = "file"
    private const val STDERR_READ_CHUNK_BYTES = 4096
    private const val PROBE_TIMEOUT_SECONDS = 60L
    private const val PROBE_KILL_WAIT_SECONDS = 5L
    private const val PROBE_DRAIN_JOIN_MILLIS = 2000L
    private const val TIMEOUT_EXIT_CODE = 124
    private const val EXIT_INVALID = 2
    private const val DEFAULT_SOURCE = "cli:corridor-seal"
    private const val DEFAULT_LIVE_DIR = "/etc/mazewall/live"
    private const val PROBE_DUMP_CLASS_INTERNAL = "dev/mazewall/enforcer/api/execution/LiveCorridorProbeMain"
    private const val PROBE_MAIN_CLASS_BINARY = "dev.mazewall.enforcer.api.execution.LiveCorridorProbeMain"
    private const val ENFORCER_MODULE = "dev.mazewall.enforcer"

    private val MANDATORY_HARDENING_JVM_ARGS =
        listOf(
            "-XX:+DisableAttachMechanism",
            "-XX:-EnableDynamicAgentLoading",
            "-Xshare:off",
            "-XX:-EnableJVMCI",
            "--enable-native-access=dev.mazewall.platform",
            "--illegal-native-access=deny",
            "--sun-misc-unsafe-memory-access=deny",
        )

    private val FORBIDDEN_LINKER_ENV_VARS = listOf("LD_PRELOAD", "LD_AUDIT")
    private val FORBIDDEN_PROBE_ENV_VARS = listOf("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "LD_PRELOAD", "LD_AUDIT")
    private val SAFE_SHELL_TOKEN = Regex("^[A-Za-z0-9_./:=,@+-]+$")

    public fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
        stderr: PrintStream = System.err,
    ): Int = execute(args, stdout, stderr, System::getenv)

    internal fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
        stderr: PrintStream = System.err,
        envLookup: (String) -> String?,
    ): Int {
        for (envVar in FORBIDDEN_LINKER_ENV_VARS) {
            if (!envLookup(envVar).isNullOrEmpty()) {
                stderr.println("FORBIDDEN ENVIRONMENT: $envVar must not be set during corridor-seal")
                return EXIT_INVALID
            }
        }
        val request = parseArgs(args)
        val manifest = PinnedArtifactsManifest.load(request.artifactsPath)
        manifest.verifyFilesOnDisk()

        require(request.targetAgent.isAbsolute && Files.isRegularFile(request.targetAgent, LinkOption.NOFOLLOW_LINKS)) {
            "Target agent must be an existing absolute regular file: ${request.targetAgent}"
        }
        require(request.probeAgent.isAbsolute && Files.isRegularFile(request.probeAgent, LinkOption.NOFOLLOW_LINKS)) {
            "Probe agent must be an existing absolute regular file: ${request.probeAgent}"
        }
        manifest.verifyPinnedNativeAgent("live_stack_agent", request.targetAgent)
        manifest.verifyPinnedNativeAgent("manifest_probe_agent", request.probeAgent)
        validateClosedGrammar(manifest, request)

        val planBytes = CorridorCliFiles.readBoundedRegularFile(request.planPath, LiveCorridorPlan.MAX_JSON_BYTES, "Corridor plan")
        val sidecar = request.sha256File ?: CorridorPlanCommand.defaultSha256Sidecar(request.planPath)
        if (!sidecar.isAbsolute || !Files.isRegularFile(sidecar, LinkOption.NOFOLLOW_LINKS)) {
            stderr.println("INVALID LiveCorridorPlan SHA-256 sidecar missing or not a regular file: $sidecar")
            return EXIT_INVALID
        }
        val expectedPlanSha = CorridorPlanCommand.readExpectedSha256File(sidecar)
        val planJson = CorridorCliFiles.decodeStrictUtf8(planBytes, "Corridor plan")
        val pinJars = manifest.classPath.map { PinnedJarSpec(it.role, it.path, includeCanonicalPath = true) }
        val verifyPlan = LiveCorridorPlanExporter.verify(planJson, expectedPlanSha, pinJars)
        val reviewPath = request.reviewFile ?: CorridorPlanCommand.defaultReviewSidecar(request.planPath)
        return when (verifyPlan) {
            is LiveCorridorVerifyResult.Invalid -> {
                stderr.println("INVALID LiveCorridorPlan: ${verifyPlan.reason}")
                EXIT_INVALID
            }
            is LiveCorridorVerifyResult.Valid ->
                verifyReceiptAndSeal(manifest, request, planBytes, reviewPath, expectedPlanSha, stdout, stderr)
        }
    }

    private fun verifyReceiptAndSeal(
        manifest: PinnedArtifactsManifest,
        request: CorridorSealCliRequest,
        planBytes: ByteArray,
        reviewPath: Path,
        expectedPlanSha: String,
        stdout: PrintStream,
        stderr: PrintStream,
    ): Int =
        when (val receipt = CorridorPlanCommand.verifyReviewReceipt(planBytes, reviewPath)) {
            is ReviewReceiptVerification.Invalid -> {
                stderr.println("INVALID review receipt: ${receipt.reason}")
                EXIT_INVALID
            }
            is ReviewReceiptVerification.Valid ->
                if (!receipt.reviewSha256.startsWith(request.approveReview)) {
                    stderr.println(
                        "REVIEW APPROVAL MISMATCH: --approve-review=${request.approveReview} " +
                            "does not match review_sha256=${receipt.reviewSha256}",
                    )
                    EXIT_INVALID
                } else {
                    sealOrDryRun(manifest, request, expectedPlanSha, receipt.reviewSha256, stdout, stderr)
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
                corridorPlanPath = request.planPath,
            )
        val javaExe = request.javaExecutable ?: Path.of(System.getProperty("java.home"), "bin", "java")
        val launchCommand = buildProductionLaunchCommand(javaExe, manifest, request)
        val formattedLaunchCommand = formatShellCommand(launchCommand)

        if (request.dryRun) {
            stdout.println("=== DRY RUN: spec.conf ===")
            stdout.print(specText)
            stdout.println("=== CANONICAL PRODUCTION LAUNCH COMMAND ===")
            stdout.println(formattedLaunchCommand)
            return 0
        }

        Files.createDirectories(effectiveOutDir)
        val specPath = effectiveOutDir.resolve("spec.conf")
        CorridorCliFiles.writeSpecAtomicReplace(specPath, specText)
        val probeExit =
            try {
                runProbeJvm(javaExe, request.probeAgent, specPath, manifest, stderr)
            } finally {
                Files.deleteIfExists(specPath)
            }
        return if (probeExit != 0) {
            stderr.println("corridor-seal probe JVM failed with exit code $probeExit")
            probeExit
        } else {
            val manifestError = verifyManifestCorridorPlan(effectiveOutDir.resolve(MANIFEST_FILE_NAME), expectedPlanSha)
            if (manifestError != null) {
                stderr.println("corridor-seal emitted manifest verification failed: $manifestError")
                EXIT_INVALID
            } else {
                stdout.println("SEALED live_dir=$effectiveOutDir plan_sha256=$expectedPlanSha review_sha256=$reviewSha")
                stdout.println("=== CANONICAL PRODUCTION LAUNCH COMMAND ===")
                stdout.println(formattedLaunchCommand)
                0
            }
        }
    }

    internal fun verifyManifestCorridorPlan(
        manifestPath: Path,
        expectedPlanSha: String,
    ): String? {
        val error: String? =
            if (!manifestPath.isAbsolute || !Files.isRegularFile(manifestPath, LinkOption.NOFOLLOW_LINKS)) {
                "manifest file missing or not a regular file: $manifestPath"
            } else {
                val manifestText =
                    CorridorCliFiles.decodeStrictUtf8(
                        CorridorCliFiles.readBoundedRegularFile(manifestPath, MAX_MANIFEST_BYTES, "Manifest"),
                        "Manifest",
                    )
                validateCorridorPlanRow(manifestPath, manifestText, expectedPlanSha)
            }
        return error
    }

    private fun validateCorridorPlanRow(
        manifestPath: Path,
        manifestText: String,
        expectedPlanSha: String,
    ): String? {
        val matchingRows =
            manifestText
                .lineSequence()
                .map { it.split('\t') }
                .filter { fields -> fields[0] == "ARTIFACT" && fields.getOrNull(MANIFEST_ROLE_FIELD) == CORRIDOR_PLAN_ROLE }
                .toList()
        val row = matchingRows.singleOrNull()
        return when {
            row == null -> "expected exactly 1 ARTIFACT $CORRIDOR_PLAN_ROLE row in $manifestPath, found ${matchingRows.size}"
            row.size != MANIFEST_ARTIFACT_ROW_FIELDS ->
                "malformed ARTIFACT $CORRIDOR_PLAN_ROLE row in $manifestPath: expected $MANIFEST_ARTIFACT_ROW_FIELDS fields, found ${row.size}"
            row[MANIFEST_KIND_FIELD] != CORRIDOR_PLAN_KIND ->
                "expected ARTIFACT $CORRIDOR_PLAN_ROLE kind '$CORRIDOR_PLAN_KIND', found '${row[MANIFEST_KIND_FIELD]}'"
            row[MANIFEST_SHA256_FIELD] != expectedPlanSha || row[MANIFEST_DIGEST_FIELD] != "sha256:$expectedPlanSha" ->
                "ARTIFACT $CORRIDOR_PLAN_ROLE sha256 mismatch: expected $expectedPlanSha, " +
                    "found ${row[MANIFEST_SHA256_FIELD]} (${row[MANIFEST_DIGEST_FIELD]})"
            else -> null
        }
    }

    internal fun validateClosedGrammar(
        manifest: PinnedArtifactsManifest,
        request: CorridorSealCliRequest,
    ) {
        require(manifest.modulePath.size in MIN_MODULE_PATH_ENTRIES..MAX_MODULE_PATH_ENTRIES) {
            "corridor-seal requires $MIN_MODULE_PATH_ENTRIES..$MAX_MODULE_PATH_ENTRIES module_path entries, got ${manifest.modulePath.size}"
        }
        require(manifest.classPath.size in MIN_CLASS_PATH_ENTRIES..MAX_CLASS_PATH_ENTRIES) {
            "corridor-seal requires $MIN_CLASS_PATH_ENTRIES..$MAX_CLASS_PATH_ENTRIES class_path entries, got ${manifest.classPath.size}"
        }
        require('=' !in request.targetAgent.toString()) {
            "corridor-seal --target-agent must not contain '=': ${request.targetAgent}"
        }
        for (entry in manifest.modulePath) {
            val raw = entry.path.toString()
            require(':' !in raw && '*' !in raw) {
                "corridor-seal module_path entry must not contain ':' or '*': $raw"
            }
        }
        for (entry in manifest.classPath) {
            val raw = entry.path.toString()
            require(':' !in raw && '*' !in raw) {
                "corridor-seal class_path entry must not contain ':' or '*': $raw"
            }
        }
        for (arg in request.targetArgs) {
            require(arg.isNotEmpty() && !arg.startsWith('@')) {
                "corridor-seal --target-arg must be non-empty and must not start with '@': $arg"
            }
        }
        require(isValidBinaryMainClass(request.targetMain)) {
            "corridor-seal --target-main must be a valid Java binary class name: ${request.targetMain}"
        }
        // jvmArgs = 7 mandatory flags + --module-path=... + --add-modules=... + -agentpath:...
        val jvmArgsCount = MANDATORY_HARDENING_JVM_ARGS.size + 3
        val processArgsCount = 1 + jvmArgsCount + 3 + request.targetArgs.size
        require(processArgsCount <= MAX_PROCESS_ARGS) {
            "corridor-seal total process_args count $processArgsCount exceeds maximum $MAX_PROCESS_ARGS"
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
                "--probe-agent", "--out-dir", "--source", "--java", "--review-file", "--sha256-file",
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
        val sha256File = singleValues["--sha256-file"]?.let(Path::of)

        require(artifactsPath.isAbsolute) { "corridor-seal --artifacts must be absolute: $artifactsPath" }
        require(planPath.isAbsolute) { "corridor-seal --plan must be absolute: $planPath" }
        require(targetAgent.isAbsolute) { "corridor-seal --target-agent must be absolute: $targetAgent" }
        require(probeAgent.isAbsolute) { "corridor-seal --probe-agent must be absolute: $probeAgent" }
        outDir?.let { require(it.isAbsolute) { "corridor-seal --out-dir must be absolute: $it" } }
        javaExecutable?.let { require(it.isAbsolute) { "corridor-seal --java must be absolute: $it" } }
        reviewFile?.let { require(it.isAbsolute) { "corridor-seal --review-file must be absolute: $it" } }
        sha256File?.let { require(it.isAbsolute) { "corridor-seal --sha256-file must be absolute: $it" } }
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
            sha256File = sha256File,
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

    private fun isValidBinaryMainClass(main: String): Boolean = main.isNotEmpty() && main.split('.').all(::isValidJavaIdentifier)

    private fun isValidJavaIdentifier(token: String): Boolean =
        token.isNotEmpty() &&
            isJavaIdentStart(token[0]) &&
            token.drop(1).all { ch -> isJavaIdentStart(ch) || ch in '0'..'9' }

    private fun isJavaIdentStart(ch: Char): Boolean = ch in 'a'..'z' || ch in 'A'..'Z' || ch == '_' || ch == '$'

    private fun isValidApprovalPrefix(value: String): Boolean =
        value.length in MIN_APPROVE_PREFIX_LENGTH..SHA256_HEX_LENGTH &&
            value.all { ch -> ch in '0'..'9' || ch in 'a'..'f' }

    private fun buildHardeningJvmArgs(manifest: PinnedArtifactsManifest): List<String> =
        buildList {
            addAll(MANDATORY_HARDENING_JVM_ARGS)
            add("--module-path=${manifest.modulePath.joinToString(":") { it.path.toString() }}")
            add("--add-modules=$ENFORCER_MODULE")
        }

    internal fun formatShellCommand(tokens: List<String>): String = tokens.joinToString(" ", transform = ::shellEscapeToken)

    internal fun shellEscapeToken(token: String): String =
        if (SAFE_SHELL_TOKEN.matches(token)) {
            token
        } else {
            "'" + token.replace("'", "'\\''") + "'"
        }

    private fun buildProductionLaunchCommand(
        javaExe: Path,
        manifest: PinnedArtifactsManifest,
        request: CorridorSealCliRequest,
    ): List<String> {
        val launchLiveDir = request.outDir ?: manifest.liveDir
        val agentArg =
            if (launchLiveDir != null) {
                "-agentpath:${request.targetAgent}=live-stack=only,live-dir=$launchLiveDir"
            } else {
                "-agentpath:${request.targetAgent}=live-stack=only"
            }
        return buildList {
            add(javaExe.toString())
            addAll(buildHardeningJvmArgs(manifest))
            add(agentArg)
            add("-cp")
            add(manifest.classPath.joinToString(":") { it.path.toString() })
            add(request.targetMain)
            addAll(request.targetArgs)
        }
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
                addAll(buildHardeningJvmArgs(manifest))
                add("-agentpath:$probeAgent=$specPath")
                add("-cp")
                add(manifest.classPath.joinToString(":") { it.path.toString() })
                add(PROBE_MAIN_CLASS_BINARY)
            }
        val builder =
            ProcessBuilder(command)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectErrorStream(false)
        for (envVar in FORBIDDEN_PROBE_ENV_VARS) {
            builder.environment().remove(envVar)
        }
        val process = builder.start()
        val capturedStderr = ByteArrayOutputStream()
        val stderrTruncated = AtomicBoolean(false)
        val drainThread = startBoundedDrainThread(process.errorStream, capturedStderr, stderrTruncated)
        return try {
            val finished = process.waitFor(PROBE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            if (!finished) {
                stderr.println("corridor-seal probe JVM timed out after ${PROBE_TIMEOUT_SECONDS}s")
                destroyAndReap(process)
                drainThread.join(PROBE_DRAIN_JOIN_MILLIS)
                TIMEOUT_EXIT_CODE
            } else {
                drainThread.join(PROBE_DRAIN_JOIN_MILLIS)
                emitCapturedStderr(capturedStderr, stderrTruncated.get(), stderr)
                process.exitValue()
            }
        } catch (interrupted: InterruptedException) {
            destroyAndReap(process)
            Thread.currentThread().interrupt()
            throw interrupted
        } finally {
            if (process.isAlive) {
                destroyAndReap(process)
            }
        }
    }

    private fun startBoundedDrainThread(
        stream: InputStream,
        sink: ByteArrayOutputStream,
        truncated: AtomicBoolean,
    ): Thread =
        Thread(
            { drainBoundedStream(stream, sink, truncated) },
            "corridor-seal-probe-stderr-drain",
        ).apply {
            isDaemon = true
            start()
        }

    private fun drainBoundedStream(
        stream: InputStream,
        sink: ByteArrayOutputStream,
        truncated: AtomicBoolean,
    ) {
        val buffer = ByteArray(STDERR_READ_CHUNK_BYTES)
        try {
            var read = stream.read(buffer)
            while (read >= 0) {
                appendBoundedChunk(sink, buffer, read, truncated)
                read = stream.read(buffer)
            }
        } catch (_: IOException) {
            // Stream closed during forcible process teardown.
        }
    }

    private fun appendBoundedChunk(
        sink: ByteArrayOutputStream,
        buffer: ByteArray,
        read: Int,
        truncated: AtomicBoolean,
    ) {
        synchronized(sink) {
            val remaining = MAX_PROBE_STDERR_BYTES - sink.size()
            if (remaining > 0) {
                sink.write(buffer, 0, minOf(read, remaining))
                if (read > remaining) truncated.set(true)
            } else {
                truncated.set(true)
            }
        }
    }

    private fun emitCapturedStderr(
        capturedStderr: ByteArrayOutputStream,
        truncated: Boolean,
        stderr: PrintStream,
    ) {
        val bytes = synchronized(capturedStderr) { capturedStderr.toByteArray() }
        val errOutput = String(bytes, StandardCharsets.UTF_8)
        if (errOutput.isNotBlank()) stderr.print(errOutput)
        if (truncated) stderr.println("\n... [probe stderr truncated at $MAX_PROBE_STDERR_BYTES bytes]")
    }

    private fun destroyAndReap(process: Process) {
        process.destroyForcibly()
        val interrupted = Thread.interrupted()
        try {
            process.waitFor(PROBE_KILL_WAIT_SECONDS, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
    }
}
