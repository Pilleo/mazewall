package io.mazewall.ffi.internal

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Optional
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ProductionDeploymentVerifierTest {
    private val coreWitnesses =
        arrayOf(
            "io.mazewall.ffi.internal.LiveStackBootstrap",
            "io.mazewall.ffi.internal.ProductionDeploymentVerifier",
            "io.mazewall.ffi.internal.RealNativeStackContexts",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt",
        )

    private val requiredV2Flags =
        listOf(
            "-XX:+DisableAttachMechanism",
            "-XX:-EnableDynamicAgentLoading",
            "-Xshare:off",
            "-XX:-EnableJVMCI",
            "--enable-native-access=io.mazewall.platform",
            "--illegal-native-access=deny",
            "--sun-misc-unsafe-memory-access=deny",
        )

    @Test
    fun `checkRequiredFlags accepts unique matches and rejects missing or duplicate flags`() {
        val required = listOf("-Xshare:off", "-XX:+DisableAttachMechanism")
        ProductionDeploymentVerifier.checkRequiredFlags(
            listOf("-Xmx64m", "-Xshare:off", "-XX:+DisableAttachMechanism"),
            required,
            true,
        )

        val missing =
            assertFailsWith<UnsupportedOperationException> {
                ProductionDeploymentVerifier.checkRequiredFlags(listOf("-Xshare:off"), required, true)
            }
        assertTrue(missing.message.orEmpty().contains("-XX:+DisableAttachMechanism"))

        val hidden =
            assertFailsWith<UnsupportedOperationException> {
                ProductionDeploymentVerifier.checkRequiredFlags(listOf("-Xshare:off"), required, false)
            }
        assertEquals("live deployment: required flag", hidden.message)

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkRequiredFlags(
                listOf("-Xshare:off", "-Xshare:off", "-XX:+DisableAttachMechanism"),
                required,
                true,
            )
        }
    }

    @Test
    fun `checkNoForbiddenVmArguments rejects overrides and respects allowJavaAgent`() {
        ProductionDeploymentVerifier.checkNoForbiddenVmArguments(
            listOf("-Xshare:off", "-XX:+DisableAttachMechanism"),
            false,
            "forbidden",
        )
        ProductionDeploymentVerifier.checkNoForbiddenVmArguments(
            listOf("-javaagent:/opt/agent.jar"),
            true,
            "forbidden",
        )

        val forbiddenArgs =
            listOf(
                "-XX:-DisableAttachMechanism",
                "-XX:+EnableDynamicAgentLoading",
                "-XX:+EnableJVMCI",
                "-Xshare:on",
                "-Xshare:auto",
                "-p",
                "-agentlib:jdwp",
                "-Xrunhprof",
                "-XX:SharedArchiveFile=/tmp/a.jsa",
                "-Djava.system.class.loader=com.example.Loader",
                "--patch-module=java.base=/tmp",
                "--module-path",
                "--add-modules",
                "--upgrade-module-path=/tmp",
                "--add-exports=java.base/sun.nio.fs=ALL-UNNAMED",
                "--add-reads=java.base=ALL-UNNAMED",
                "--add-opens=java.base/sun.nio.fs=ALL-UNNAMED",
                "--enable-native-access=ALL-UNNAMED",
                "--illegal-native-access=warn",
                "--illegal-native-access=permit",
                "--sun-misc-unsafe-memory-access=allow",
                "--sun-misc-unsafe-memory-access=warn",
                "-p=/tmp",
                "-Xbootclasspath/a:/tmp",
            )
        for (arg in forbiddenArgs) {
            val ex =
                assertFailsWith<UnsupportedOperationException>("expected rejection for $arg") {
                    ProductionDeploymentVerifier.checkNoForbiddenVmArguments(listOf(arg), false, "rejected:$arg")
                }
            assertEquals("rejected:$arg", ex.message)
        }

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkNoForbiddenVmArguments(listOf("-javaagent:/opt/a.jar"), false, "no-agent")
        }
    }

    @Test
    fun `sha256File hashes content and enforces maxBytes`(
        @TempDir dir: Path,
    ) {
        val file = dir.resolve("payload.bin")
        val content = "mazewall-verifier-sha256".encodeToByteArray()
        Files.write(file, content)
        val expected = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content))

        assertEquals(expected, ProductionDeploymentVerifier.sha256File(file, 1024L, "too large"))
        assertEquals(expected, ProductionDeploymentVerifier.sha256File(file, -1L, "too large"))

        val ex =
            assertFailsWith<UnsupportedOperationException> {
                ProductionDeploymentVerifier.sha256File(file, 4L, "too large")
            }
        assertEquals("too large", ex.message)
    }

    @Test
    fun `measureClasspath allows benign third-party duplicates and rejects protected duplicates aliases and manifest Class-Path`(
        @TempDir dir: Path,
    ) {
        val jar1 = writeJar(dir.resolve("a.jar"), entries = mapOf("pkg/Foo.class" to byteArrayOf(1)))
        val jar2 = writeJar(dir.resolve("b.jar"), entries = mapOf("pkg/Foo.class" to byteArrayOf(2)))
        val manifestJar = writeJar(dir.resolve("c.jar"), manifestClassPath = "a.jar")

        val resolvedPaths = mutableListOf<Path>()
        val resolvedHashes = mutableListOf<String>()
        ProductionDeploymentVerifier.measureClasspath(listOf(jar1.toString(), jar2.toString()), resolvedPaths, resolvedHashes)
        assertEquals(listOf(jar1, jar2), resolvedPaths)

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf(jar1.toString(), jar1.toString()), mutableListOf(), mutableListOf())
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf(manifestJar.toString()), mutableListOf(), mutableListOf())
        }

        val mzJar1 = writeJar(dir.resolve("mz1.jar"), entries = mapOf("io/mazewall/Foo.class" to byteArrayOf(1)))
        val mzJar2 = writeJar(dir.resolve("mz2.jar"), entries = mapOf("io/mazewall/Foo.class" to byteArrayOf(2)))
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf(mzJar1.toString(), mzJar2.toString()), mutableListOf(), mutableListOf())
        }

        val witnessJar1 = writeJar(dir.resolve("w1.jar"), entries = mapOf("com/example/Witness.class" to byteArrayOf(1)))
        val witnessJar2 = writeJar(dir.resolve("w2.jar"), entries = mapOf("com/example/Witness.class" to byteArrayOf(2)))
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(
                listOf(witnessJar1.toString(), witnessJar2.toString()),
                mutableListOf(),
                mutableListOf(),
                setOf("com.example.Witness"),
            )
        }

        val mrJar1 = writeJar(dir.resolve("mr1.jar"), entries = mapOf("io/mazewall/Bar.class" to byteArrayOf(1)))
        val mrJar2 =
            writeJar(
                dir.resolve("mr2.jar"),
                entries = mapOf("META-INF/versions/25/io/mazewall/Bar.class" to byteArrayOf(2)),
                multiRelease = true,
            )
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf(mrJar1.toString(), mrJar2.toString()), mutableListOf(), mutableListOf())
        }
    }

    @Test
    fun `validateAndCopyProjection scales to 8192 fields and rejects NUL oversized and excess fields`() {
        val valid = listOf("mazewall-observed-java/2", "CLOSED_V1", "ONLY")
        assertEquals(valid, ProductionDeploymentVerifier.validateAndCopyProjection(valid).toList())
        assertEquals(2049, ProductionDeploymentVerifier.validateAndCopyProjection(List(2049) { "x" }).size)
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.validateAndCopyProjection(listOf("bad\u0000field"))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.validateAndCopyProjection(listOf("x".repeat(4097)))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.validateAndCopyProjection(List(8193) { "x" })
        }
    }

    @Test
    fun `observeCheckedV2 accepts over 64 witnesses and rejects over 512`(
        @TempDir dir: Path,
    ) {
        val agent = Files.write(dir.resolve("libmazewall_live_stack.so"), byteArrayOf(1)).toRealPath()
        val id =
            LiveStackBootstrap.LiveDeploymentIdentity(
                LiveStackBootstrap.Profile.CLOSED_V1,
                LiveStackBootstrap.Variant.ONLY,
                "sha256:${"a".repeat(64)}",
                listOf(LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), "a".repeat(64), "ab", "src")),
                requiredV2Flags + "-agentpath:$agent=live-stack=only",
                listOf(agent.toString(), agent.toString()),
                "helper",
                emptyList(),
                emptyList(),
                listOf(2, 257),
                Optional.empty(),
            )
        val tooManyWitnesses = coreWitnesses.toList() + List(508) { "com.example.W$it" }
        assertEquals(513, tooManyWitnesses.size)
        val ex =
            assertFailsWith<UnsupportedOperationException> {
                ProductionDeploymentVerifier.observeCheckedV2(id, tooManyWitnesses.toTypedArray(), env(dir, args = id.effectiveVmArguments()))
            }
        assertEquals("live deployment: invalid v2 inputs", ex.message)

        val over64Witnesses = coreWitnesses.toList() + List(65) { "com.example.W$it" }
        val nonBoundsFailure =
            assertFailsWith<UnsupportedOperationException> {
                ProductionDeploymentVerifier.observeCheckedV2(id, over64Witnesses.toTypedArray(), env(dir, osName = "Darwin", args = id.effectiveVmArguments()))
            }
        assertEquals("live deployment: runtime mismatch", nonBoundsFailure.message)
    }

    @Test
    fun `observeCheckedV2 rejects non-Linux non-amd64 blank runtime and bad routes`(
        @TempDir dir: Path,
    ) {
        val agent = Files.write(dir.resolve("libmazewall_live_stack.so"), byteArrayOf(1)).toRealPath()
        val id =
            LiveStackBootstrap.LiveDeploymentIdentity(
                LiveStackBootstrap.Profile.CLOSED_V1,
                LiveStackBootstrap.Variant.ONLY,
                "sha256:${"a".repeat(64)}",
                listOf(LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), "a".repeat(64), "ab", "src")),
                requiredV2Flags + "-agentpath:$agent=live-stack=only",
                listOf(agent.toString(), agent.toString()),
                "helper",
                emptyList(),
                emptyList(),
                listOf(2, 257),
                Optional.empty(),
            )
        val badOs = env(dir, osName = "Darwin", args = id.effectiveVmArguments())
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeCheckedV2(id, coreWitnesses, badOs)
        }
        val badArch = env(dir, osArch = "aarch64", args = id.effectiveVmArguments())
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeCheckedV2(id, coreWitnesses, badArch)
        }
        val blankVersion = env(dir, runtimeVersion = "", args = id.effectiveVmArguments())
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeCheckedV2(id, coreWitnesses, blankVersion)
        }
        val badAgent = env(dir, args = requiredV2Flags)
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeCheckedV2(id, coreWitnesses, badAgent)
        }
    }

    @Test
    fun `checkAgentArgument accepts default and valid live-dir and rejects malformed options`(
        @TempDir dir: Path,
    ) {
        val agent = Files.write(dir.resolve("libmazewall_live_stack.so"), byteArrayOf(1)).toRealPath()
        val id =
            LiveStackBootstrap.LiveDeploymentIdentity(
                LiveStackBootstrap.Profile.CLOSED_V1,
                LiveStackBootstrap.Variant.ONLY,
                "sha256:${"a".repeat(64)}",
                listOf(LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), "a".repeat(64), "ab", "src")),
                requiredV2Flags + "-agentpath:$agent=live-stack=only",
                listOf(agent.toString(), agent.toString()),
                "helper",
                emptyList(),
                emptyList(),
                listOf(2, 257),
                Optional.empty(),
            )
        ProductionDeploymentVerifier.checkAgentArgument(id, requiredV2Flags + "-agentpath:$agent=live-stack=only")
        ProductionDeploymentVerifier.checkAgentArgument(id, requiredV2Flags + "-agentpath:$agent=live-stack=only,live-dir=/opt/mazewall/live")
        ProductionDeploymentVerifier.checkAgentArgument(id, requiredV2Flags + "-agentpath:$agent=live-stack=only,live-dir=/tmp/app_1.2+test/live")

        for (bad in listOf(
            "-agentpath:$agent=live-stack=only,live-dir=",
            "-agentpath:$agent=live-stack=only,live-dir=/",
            "-agentpath:$agent=live-stack=only,live-dir=/opt/live/",
            "-agentpath:$agent=live-stack=only,live-dir=opt/live",
            "-agentpath:$agent=live-stack=only,live-dir=/opt//live",
            "-agentpath:$agent=live-stack=only,live-dir=/opt/./live",
            "-agentpath:$agent=live-stack=only,live-dir=/opt/../etc",
            "-agentpath:$agent=live-stack=only,live-dir=/opt/live,extra=1",
            "-agentpath:$agent=live-stack=only,live-dir=/opt/bad space",
            "-agentpath:$agent=live-stack=shared",
        )) {
            assertFailsWith<UnsupportedOperationException>("expected rejection for $bad") {
                ProductionDeploymentVerifier.checkAgentArgument(id, requiredV2Flags + bad)
            }
        }

        val eqDir = Files.createDirectories(dir.resolve("a=b")).toRealPath()
        val eqAgent = Files.write(eqDir.resolve("lib.so"), byteArrayOf(1)).toRealPath()
        val eqId =
            LiveStackBootstrap.LiveDeploymentIdentity(
                LiveStackBootstrap.Profile.CLOSED_V1,
                LiveStackBootstrap.Variant.ONLY,
                "sha256:${"a".repeat(64)}",
                listOf(LiveStackBootstrap.ArtifactIdentity("agent", eqAgent.toString(), "a".repeat(64), "ab", "src")),
                requiredV2Flags + "-agentpath:$eqAgent=live-stack=only",
                listOf(eqAgent.toString(), eqAgent.toString()),
                "helper",
                emptyList(),
                emptyList(),
                listOf(2, 257),
                Optional.empty(),
            )
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkAgentArgument(eqId, requiredV2Flags + "-agentpath:$eqAgent=live-stack=only")
        }
    }

    @Test
    fun `verifyCmdlineJvmArgsMatch enforces exact 1-to-1 JVM arg slice before -cp`() {
        val vmArgs = listOf("-XX:+UseG1GC", "-Xshare:off", "-Dapp.env=prod")
        val matching = listOf("/usr/bin/java") + vmArgs + listOf("-cp", "/a.jar:/b.jar", "com.example.Main")
        ProductionDeploymentVerifier.verifyCmdlineJvmArgsMatch(vmArgs, matching)

        val extraEnvArg = listOf("/usr/bin/java") + vmArgs.dropLast(1) + listOf("-cp", "/a.jar:/b.jar", "com.example.Main")
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.verifyCmdlineJvmArgsMatch(vmArgs, extraEnvArg)
        }
        val extraCmdlineArg = listOf("/usr/bin/java") + vmArgs + listOf("-Dapp.extra=1", "-cp", "/a.jar:/b.jar", "com.example.Main")
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.verifyCmdlineJvmArgsMatch(vmArgs, extraCmdlineArg)
        }
        val altClasspath = listOf("/usr/bin/java") + vmArgs + listOf("-classpath", "/a.jar:/b.jar", "com.example.Main")
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.verifyCmdlineJvmArgsMatch(vmArgs, altClasspath)
        }
    }

    @Test
    fun `checkNoForbiddenVmArguments rejects dangerous XX and system D flags while allowing production flags`() {
        ProductionDeploymentVerifier.checkNoForbiddenVmArguments(
            listOf("-XX:+UseG1GC", "-XX:MaxRAMPercentage=75.0", "-Xlog:gc=info:stdout:time,level,tags", "-Dapp.env=prod"),
            false,
            "forbidden",
        )
        for (bad in listOf(
            "-XX:OnError=/bin/sh",
            "-XX:OnOutOfMemoryError=id",
            "-XX:+UnlockDiagnosticVMOptions",
            "-XX:+HeapDumpOnOutOfMemoryError",
            "-XX:Flags=/tmp/f",
            "-XX:HeapDumpPath=/tmp",
            "-XX:CompileCommand=print,*",
            "-XX:StartFlightRecording=filename=/tmp/r.jfr",
            "-XX:FlightRecorderOptions=stackdepth=64",
            "-XX:ReplayDataFile=/tmp/replay",
            "-Djava.security.policy=/tmp/p",
            "-Djavax.net.ssl.trustStore=/tmp/t",
            "-Djdk.module.illegalAccess=permit",
            "-Dsun.misc.unsafe.memory.access=allow",
            "-Dcom.sun.management.jmxremote",
            "-Dmazewall.mode=off",
            "-Dio.mazewall.bypass=true",
        )) {
            assertFailsWith<UnsupportedOperationException>("expected rejection for $bad") {
                ProductionDeploymentVerifier.checkNoForbiddenVmArguments(listOf(bad), false, "rejected:$bad")
            }
        }
    }

    @Test
    fun `LiveDeploymentHandles fromProtectedStartup builds handle from checked agent and enforcer jar`(
        @TempDir dir: Path,
    ) {
        val agent = Files.write(dir.resolve("libmazewall_live_stack.so"), byteArrayOf(1)).toRealPath()
        val enforcerJar = Files.write(dir.resolve("enforcer.jar"), byteArrayOf(2)).toRealPath()
        val handle = LiveDeploymentHandles.fromProtectedStartup(requiredV2Flags + "-agentpath:$agent=live-stack=only", enforcerJar)
        assertTrue(handle.isClosedOnlyNoRetransform)
        assertEquals(listOf(2, 257), handle.routeSubset)
        assertEquals(agent, handle.agentArtifact)
        assertEquals(listOf("agent", "enforcer"), handle.artifacts.map { it.role })

        assertFailsWith<UnsupportedOperationException> {
            LiveDeploymentHandles.fromProtectedStartup(requiredV2Flags, enforcerJar)
        }
        assertFailsWith<UnsupportedOperationException> {
            LiveDeploymentHandles.fromProtectedStartup(requiredV2Flags + "-agentpath:$agent=live-stack=shared", enforcerJar)
        }
        assertFailsWith<UnsupportedOperationException> {
            LiveDeploymentHandles.fromProtectedStartup(requiredV2Flags + "-agentpath:$agent=live-stack=only", agent)
        }
    }

    @Test
    fun `validateModularFlags and measureJarEntries enforce strict JPMS boundaries`(
        @TempDir dir: Path,
    ) {
        val mp1 = writeJar(dir.resolve("platform.jar"), entries = mapOf("io/mazewall/platform/A.class" to byteArrayOf(1)))
        val mp2 = writeJar(dir.resolve("enforcer.jar"), entries = mapOf("io/mazewall/enforcer/B.class" to byteArrayOf(2)))
        val appJar = writeJar(dir.resolve("app.jar"), entries = mapOf("com/example/App.class" to byteArrayOf(3)))
        val badAppJar = writeJar(dir.resolve("bad-app.jar"), entries = mapOf("io/mazewall/Spoof.class" to byteArrayOf(4)))

        val mpList = listOf(mp1.toString(), mp2.toString())
        val mpFlag = "--module-path=" + mpList.joinToString(":")
        ProductionDeploymentVerifier.validateModularFlags(listOf(mpFlag, "--add-modules=io.mazewall.enforcer"), mpList)
        ProductionDeploymentVerifier.validateModularFlags(listOf(mpFlag, "--add-modules=io.mazewall.enforcer,java.logging"), mpList)
        ProductionDeploymentVerifier.checkNoForbiddenVmArguments(listOf("--add-opens=java.base/sun.nio.fs=io.mazewall.enforcer"), false, "forbidden")

        for (badArgs in listOf(
            listOf("--module-path=$mp1", "--add-modules=io.mazewall.enforcer"),
            listOf(mpFlag, "--add-modules=ALL-MODULE-PATH"),
            listOf(mpFlag, "--add-modules=java.base"),
            listOf(mpFlag, "--add-modules=io.mazewall.enforcer", "--add-modules=io.mazewall.enforcer"),
            listOf(mpFlag, "--add-modules=io.mazewall.enforcer,io.mazewall.enforcer"),
        )) {
            assertFailsWith<UnsupportedOperationException>("expected rejection for $badArgs") {
                ProductionDeploymentVerifier.validateModularFlags(badArgs, mpList)
            }
        }

        val seen = mutableListOf<Path>()
        val protectedNames = mutableSetOf<String>()
        val mpOut = mutableListOf<Path>()
        val mpHashes = mutableListOf<String>()
        ProductionDeploymentVerifier.measureJarEntries(mpList, mpOut, mpHashes, emptySet(), false, seen, protectedNames, "module path")
        val cpOut = mutableListOf<Path>()
        val cpHashes = mutableListOf<String>()
        ProductionDeploymentVerifier.measureJarEntries(listOf(appJar.toString()), cpOut, cpHashes, emptySet(), true, seen, protectedNames, "classpath")
        assertEquals(listOf(appJar), cpOut)

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureJarEntries(listOf(badAppJar.toString()), mutableListOf(), mutableListOf(), emptySet(), true, ArrayList(seen), HashSet(protectedNames), "classpath")
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureJarEntries(listOf(mp1.toString()), mutableListOf(), mutableListOf(), emptySet(), true, ArrayList(seen), HashSet(protectedNames), "classpath")
        }
    }

    private fun env(
        dir: Path,
        runtimeVersion: String = "25.0.0",
        vmName: String = "OpenJDK 64-Bit Server VM",
        vendor: String = "Ubuntu",
        osName: String = "Linux",
        osArch: String = "amd64",
        args: List<String> = requiredV2Flags,
        classpath: List<String> = emptyList(),
    ): ProductionDeploymentVerifier.ObservationEnv =
        ProductionDeploymentVerifier.ObservationEnv(
            runtimeVersion,
            vmName,
            vendor,
            osName,
            osArch,
            dir.toRealPath(),
            args,
            classpath,
            ProductionDeploymentVerifier.WitnessLookup { name -> Class.forName(name, false, ClassLoader.getSystemClassLoader()) },
        )

    private fun writeJar(
        path: Path,
        entries: Map<String, ByteArray> = emptyMap(),
        manifestClassPath: String? = null,
        multiRelease: Boolean = false,
    ): Path {
        val manifest =
            Manifest().apply {
                mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
                if (manifestClassPath != null) mainAttributes[Attributes.Name.CLASS_PATH] = manifestClassPath
                if (multiRelease) mainAttributes[Attributes.Name("Multi-Release")] = "true"
            }
        JarOutputStream(Files.newOutputStream(path), manifest).use { out ->
            for ((name, bytes) in entries) {
                out.putNextEntry(JarEntry(name))
                out.write(bytes)
                out.closeEntry()
            }
        }
        return path.toRealPath()
    }
}
