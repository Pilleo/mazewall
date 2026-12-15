package io.mazewall.profiler.tierE.tools

import io.mazewall.testing.containers.ContainerEndpoint
import io.mazewall.testing.containers.runContainerCommand
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.Locale
import java.util.concurrent.TimeUnit

internal object TierETrustworthyContainerCommands {
    private val transferTimeout: Duration = Duration.ofMinutes(5)
    private val cleanupTimeout: Duration = Duration.ofSeconds(15)

    data class BuilderSpec(
        val containerName: String,
        val workspaceVolume: String,
        val cacheVolume: String,
        val cpuSet: String,
        val image: String,
        val nativeBuildType: String,
        val nativePackage: Path?,
        val expectedNativeImageId: String?,
        val expectedNativeArchitecture: String?,
    )

    fun cacheVolumeName(
        uid: Int,
        wrapperProperties: Path,
        imageId: String,
    ): String {
        val keyBytes = Files.readAllBytes(wrapperProperties) + imageId.toByteArray(Charsets.UTF_8)
        val key = MessageDigest
            .getInstance("SHA-256")
            .digest(keyBytes)
            .joinToString("") { "%02x".format(Locale.ROOT, it) }
            .take(12)
        return "mazewall-tier-e-benchmark-cache-$uid-$key"
    }

    fun builderCreateArgs(
        spec: BuilderSpec,
        isX86: Boolean,
    ): List<String> =
        buildList {
            addAll(
                listOf(
                    "create",
                    "--init",
                    "--name",
                    spec.containerName,
                    "--cpuset-cpus=${spec.cpuSet}",
                    "-e",
                    "MAZEWALL_TIER_E_REPOSITORY_DIR=/workspace",
                    "-e",
                    "MAZEWALL_TIER_E_BUILD_CACHE_ROOT=/benchmark-cache",
                    "-e",
                    "MAZEWALL_TIER_E_NATIVE_BUILD_TYPE=${spec.nativeBuildType}",
                    "-e",
                    "${TierEBenchmarkBundleFingerprint.SOURCE_PATHS_ENV}=/workspace/.tier-e-source-paths.nul",
                    "-v",
                    "${spec.workspaceVolume}:/workspace",
                    "-v",
                    "${spec.cacheVolume}:/benchmark-cache",
                ),
            )
            val pkg = spec.nativePackage
            if (pkg != null) {
                addAll(
                    listOf(
                        "-v",
                        "${pkg.toRealPath()}:/native-package:ro",
                        "-e",
                        "MAZEWALL_TIER_E_NATIVE_PACKAGE_ROOT=/native-package",
                        "-e",
                        "MAZEWALL_TIER_E_NATIVE_PACKAGE_IMAGE_ID=${requireNotNull(spec.expectedNativeImageId)}",
                        "-e",
                        "MAZEWALL_TIER_E_NATIVE_PACKAGE_ARCH=${requireNotNull(spec.expectedNativeArchitecture)}",
                    ),
                )
            }
            addAll(listOf("-w", "/workspace", spec.image))
            addAll(
                TierEBenchmarkBootstrap.command(
                    Path.of("/workspace"),
                    Path.of("/workspace/.tier-e-bundle"),
                    isX86,
                    pkg?.let { Path.of("/native-package") },
                ),
            )
        }

    fun verificationCreateArgs(
        containerName: String,
        workspaceVolume: String,
        cacheVolume: String,
        image: String,
    ): List<String> =
        listOf(
            "create",
            "--init",
            "--name",
            containerName,
            "-v",
            "$workspaceVolume:/workspace",
            "-v",
            "$cacheVolume:/benchmark-cache",
            "-w",
            "/workspace",
            "-e",
            "GRADLE_USER_HOME=/benchmark-cache/gradle-home",
            image,
            "/workspace/gradlew",
            "--no-daemon",
            "--project-cache-dir",
            "/benchmark-cache/gradle-verification-project-cache",
            ":profiler:test",
            "--tests",
            "io.mazewall.profiler.tierE.stress.TierECommonFileWorkloadTest",
        )

    fun stageWorkspace(
        endpoint: ContainerEndpoint,
        runId: String,
        workspaceVolume: String,
        repository: Path,
        image: String,
    ) {
        val scopedPaths = TierEBenchmarkBundleFingerprint.listScopedPaths(repository)
        val tar = Files.createTempFile("tier-e-trustworthy-source-", ".tar")
        var pathsFile: Path? = null
        var primary: Throwable? = null
        try {
            TierERootfulSourceTransfer.archive(repository, tar)
            pipeIntoContainer(
                endpoint,
                "$runId-transfer",
                workspaceVolume,
                image,
                tar,
                listOf("tar", "-C", "/workspace", "-xf", "-"),
                "Tier E source transfer failed",
            )
            val createdPaths = Files.createTempFile("tier-e-trustworthy-paths-", ".nul")
            pathsFile = createdPaths
            Files.write(
                createdPaths,
                scopedPaths.joinToString("\u0000", postfix = if (scopedPaths.isEmpty()) "" else "\u0000").toByteArray(Charsets.UTF_8),
            )
            pipeIntoContainer(
                endpoint,
                "$runId-paths",
                workspaceVolume,
                image,
                createdPaths,
                listOf("sh", "-c", "cat > /workspace/.tier-e-source-paths.nul"),
                "Tier E source path transfer failed",
            )
        } catch (
            @Suppress("TooGenericExceptionCaught")
            error: Throwable,
        ) {
            primary = error
            throw error
        } finally {
            deleteTempQuietly(tar, primary)
            pathsFile?.let { deleteTempQuietly(it, primary) }
        }
    }

    fun exportContainerBundle(
        endpoint: ContainerEndpoint,
        containerName: String,
        artifacts: Path,
        bundle: Path,
    ) {
        val staging = Files.createTempDirectory(artifacts, ".tier-e-bundle-export-")
        try {
            val copied = runContainerCommand(
                endpoint.command("cp", "$containerName:/workspace/.tier-e-bundle/.", "$staging/"),
                Duration.ofMinutes(2),
            )
            check(copied.exitCode == 0) { "Tier E bundle export failed (${copied.exitCode}): ${copied.output}" }
            Files.createDirectories(bundle)
            TierETrustedArtifactExport.publish(staging, bundle)
        } catch (
            @Suppress("TooGenericExceptionCaught")
            primary: Throwable,
        ) {
            deleteContextTree(staging)?.let { primary.addSuppressed(it) }
            throw primary
        }
        deleteContextTree(staging)?.let { throw it }
    }

    private fun pipeIntoContainer(
        endpoint: ContainerEndpoint,
        name: String,
        workspaceVolume: String,
        image: String,
        inputFile: Path,
        entrypointAndArgs: List<String>,
        errorPrefix: String,
    ) {
        val outputFile = Files.createTempFile("tier-e-pipe-", ".log")
        var primary: Throwable? = null
        try {
            val command = endpoint.command(
                "run",
                "--rm",
                "-i",
                "--name",
                name,
                "-v",
                "$workspaceVolume:/workspace",
                "--entrypoint",
                entrypointAndArgs.first(),
                image,
                *entrypointAndArgs.drop(1).toTypedArray(),
            )
            val process = ProcessBuilder(command)
                .redirectInput(inputFile.toFile())
                .redirectErrorStream(true)
                .redirectOutput(outputFile.toFile())
                .start()
            val finished = process.waitFor(transferTimeout.toMillis(), TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
                process.waitFor(cleanupTimeout.toMillis(), TimeUnit.MILLISECONDS)
                val partial = runCatching { Files.readString(outputFile) }.getOrDefault("")
                error("$errorPrefix (timed out): $partial")
            }
            val message = runCatching { Files.readString(outputFile) }.getOrDefault("")
            check(process.exitValue() == 0) { "$errorPrefix: $message" }
        } catch (
            @Suppress("TooGenericExceptionCaught")
            error: Throwable,
        ) {
            primary = error
            runCatching {
                runContainerCommand(endpoint.command("rm", "-f", name), cleanupTimeout)
            }.onFailure { cleanup ->
                error.addSuppressed(cleanup)
            }
            throw error
        } finally {
            deleteTempQuietly(outputFile, primary)
        }
    }

    private fun deleteTempQuietly(
        path: Path,
        primary: Throwable?,
    ) {
        runCatching {
            Files.deleteIfExists(path)
        }.onFailure { cleanup ->
            primary?.addSuppressed(cleanup)
        }
    }
}
