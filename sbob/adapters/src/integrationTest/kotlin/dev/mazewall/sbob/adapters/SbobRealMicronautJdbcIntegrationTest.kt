package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.schema.PackagingLayout
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal class SbobRealMicronautJdbcIntegrationTest {
    @Test
    fun `enforces sealed CLASSPATH_DIR real Micronaut Netty Serde SQLite app under Stage K0 and K1`(
        @TempDir tmp: Path,
    ) {
        val agentJar = RealMicronautAotHarness.requireAgentJar()
        val compileSupportJar = RealMicronautAotHarness.requireCompileSupportJar()
        val processorLibs = RealMicronautAotHarness.resolveJars("sbob.micronaut.processorClasspath")
        val appLibs = RealMicronautAotHarness.resolveJars("sbob.micronaut.appRuntimeClasspath")
        val paths = RealMicronautAotHarness.createFixturePaths(tmp)

        val classesDir = tmp.resolve("app-classes")
        val resourcesDir = tmp.resolve("app-resources")
        val srcDir = tmp.resolve("app-src")
        RealMicronautAotHarness.compileMicronautApp(
            classesDir = classesDir,
            resourcesDir = resourcesDir,
            srcDir = srcDir,
            appLibs = appLibs,
            processorLibs = processorLibs,
            compileSupportJar = compileSupportJar,
            dbFile = paths.dbFile,
        )

        val built =
            RealMicronautAotHarness.buildAndSealClasspathDir(
                tmp = tmp,
                classesDir = classesDir,
                resourcesDir = resourcesDir,
                appLibs = appLibs,
                options =
                    RealMicronautAotHarness.fixtureOptions(
                        layout = PackagingLayout.CLASSPATH_DIR,
                        profileName = "micronaut-orders-dist",
                        waivers = RealMicronautAotHarness.fixtureWaivers(),
                    ),
            )
        RealMicronautAotHarness.verifyStaticProfileInvariants(
            verified = built.verified,
            reachableClasses = built.reachableClasses,
            expectSteadyStateDrops = true,
        )
        val summaryIds =
            built.verified.jvmProfile.audit.appliedLibrarySummaries
                .map { it.id }
                .toSet()
        assertTrue("builtin:io.micronaut:micronaut-inject" in summaryIds, "Expected micronaut-inject summary in $summaryIds")
        assertTrue("builtin:io.micronaut:micronaut-http-server-netty" in summaryIds, "Expected micronaut-http-server-netty summary in $summaryIds")
        assertTrue("builtin:io.micronaut.serde:*" in summaryIds, "Expected micronaut-serde summary in $summaryIds")

        val caps = RealMicronautAotHarness.assumeKernelReady(requireLandlock = false)
        val useLandlock = caps.landlockSupported && caps.landlockAbiVersion >= 1
        val cp = "${built.sealedDir}/classes${File.pathSeparator}${built.sealedDir}/resources${File.pathSeparator}${built.sealedDir}/libs/*"
        RealMicronautAotHarness
            .startConfinedServer(
                agentJar = agentJar,
                launchArgs = listOf("-cp", cp, "com.acme.micronaut.Application"),
                paths = paths,
                useLandlockWriteAllowlist = useLandlock,
            ).use { server ->
                RealMicronautAotHarness.verifyLiveEndpoints(
                    server,
                    paths,
                    verifyBindDenied = true,
                    verifyLandlockWriteDenied = useLandlock,
                )
            }
    }

    @Test
    fun `enforces shaded FAT_JAR real Micronaut Netty Serde SQLite app via appPackagePrefixes`(
        @TempDir tmp: Path,
    ) {
        val agentJar = RealMicronautAotHarness.requireAgentJar()
        val compileSupportJar = RealMicronautAotHarness.requireCompileSupportJar()
        val processorLibs = RealMicronautAotHarness.resolveJars("sbob.micronaut.processorClasspath")
        val appLibs = RealMicronautAotHarness.resolveJars("sbob.micronaut.appRuntimeClasspath")
        val paths = RealMicronautAotHarness.createFixturePaths(tmp)

        val classesDir = tmp.resolve("shadow-classes")
        val resourcesDir = tmp.resolve("shadow-resources")
        val srcDir = tmp.resolve("shadow-src")
        RealMicronautAotHarness.compileMicronautApp(
            classesDir = classesDir,
            resourcesDir = resourcesDir,
            srcDir = srcDir,
            appLibs = appLibs,
            processorLibs = processorLibs,
            compileSupportJar = compileSupportJar,
            dbFile = paths.dbFile,
        )

        val built =
            RealMicronautAotHarness.buildAndSealShadowFatJar(
                tmp = tmp,
                classesDir = classesDir,
                resourcesDir = resourcesDir,
                appLibs = appLibs,
                options =
                    RealMicronautAotHarness.fixtureOptions(
                        layout = PackagingLayout.FAT_JAR,
                        profileName = "micronaut-orders-shadow",
                        waivers = RealMicronautAotHarness.fixtureWaivers(),
                        appPackagePrefixes = setOf("com.acme.micronaut"),
                    ),
            )
        RealMicronautAotHarness.verifyStaticProfileInvariants(
            verified = built.verified,
            reachableClasses = built.reachableClasses,
            expectSteadyStateDrops = false,
            expectProcessExecDenied = false,
        )

        val caps = RealMicronautAotHarness.assumeKernelReady(requireLandlock = false)
        val useLandlock = caps.landlockSupported && caps.landlockAbiVersion >= 1
        RealMicronautAotHarness
            .startConfinedServer(
                agentJar = agentJar,
                launchArgs = listOf("-jar", built.sealedJar.toString()),
                paths = paths,
                useLandlockWriteAllowlist = useLandlock,
            ).use { server ->
                RealMicronautAotHarness.verifyLiveEndpoints(
                    server,
                    paths,
                    verifyBindDenied = false,
                    verifyExecDenied = false,
                    verifyLandlockWriteDenied = useLandlock,
                )
            }
    }
}
