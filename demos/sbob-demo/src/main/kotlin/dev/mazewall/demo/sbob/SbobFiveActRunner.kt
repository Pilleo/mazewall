package dev.mazewall.demo.sbob

import dev.mazewall.enforcer.api.KernelFeatureMatrix
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.sbob.core.ExplodedAotUniverse
import dev.mazewall.sbob.core.FatJarUniverse
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.GeneratorResult
import dev.mazewall.sbob.core.JarSealer
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.SbobGenerator
import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.graalvm.BenchmarkReport
import dev.mazewall.sbob.graalvm.PointsToMethodNode
import dev.mazewall.sbob.graalvm.PointsToUniverseData
import dev.mazewall.sbob.graalvm.PointsToUniverseExtractor
import dev.mazewall.sbob.graalvm.RtaVsPointsToBenchmark
import dev.mazewall.sbob.runtime.ContainedThreadEnclaveExecutor
import dev.mazewall.sbob.runtime.KernelEnforcementBackend
import dev.mazewall.sbob.runtime.StartupFlagCheckInput
import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.SbobWaivers
import dev.mazewall.sbob.schema.TriggerType
import dev.mazewall.sbob.spring.SbobEnclaveDispatcher
import dev.mazewall.sbob.spring.SbobNativeBootstrap
import dev.mazewall.sbob.spring.SbobRuntimeContext
import dev.mazewall.sbob.spring.SbobStageK1RatchetListener
import org.springframework.boot.SpringApplication
import org.springframework.boot.context.event.ApplicationReadyEvent
import org.springframework.context.annotation.AnnotationConfigApplicationContext
import org.springframework.core.Ordered
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.TimeUnit
import java.util.function.Supplier
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Structured output from each act of the 5-Act SBoB showcase. */
data class FiveActReport(
    val act1: Act1Summary,
    val act2: Act2Summary,
    val act3: Act3Summary,
    val act4: Act4Summary,
    val act5: Act5Summary,
)

data class Act1Summary(
    val sealedJarPath: Path,
    val allowedClassCount: Int,
    val deadGadgetPruned: Boolean,
    val absentAndDeniedEffects: List<JvmEffect>,
    val steadyStateDrops: List<JvmEffect>,
    val discoveredEndpoints: List<String>,
)

data class Act2Summary(
    val unboundEscapeExitCode: ExitCode,
    val unboundWitnessLastHop: String,
    val boundReflectionSucceeded: Boolean,
    val allowlistTamperExitCode: ExitCode,
    val closedSetSmuggleExitCode: ExitCode,
)

data class Act3Summary(
    val normalLaunchExitCode: Int,
    val poisonClassBlocked: Boolean,
    val aotDisabledExitCode: Int,
    val fileWriterFlagExitCode: Int,
    val aotCacheFlagExitCode: Int,
)

data class Act4Summary(
    val childRefreshPrematurelyRatcheted: Boolean,
    val listenerOrderHighestPrecedence: Boolean,
    val phase0PreInitCount: Int,
    val ratchetIdempotent: Boolean,
    val stageK1KernelEvents: List<String>,
)

data class Act5Summary(
    val aiToolId: String,
    val aiToolDeniedEffectCount: Int,
    val aiToolEnclaveDispatched: Boolean,
    val aiToolEnclaveOutput: String,
    val processRetainsTcpConnect: Boolean,
    val graalBenchmarkReport: BenchmarkReport,
    val nativeStageK0Events: List<String>,
)

/**
 * Self-contained 5-Act security showcase exercising every layer of SBoB static generation,
 * fail-closed sealing, HotSpot `-javaagent` bytecode confinement, Spring Stage K1 two-stage
 * ratcheting, `@Tool` enclaves, and GraalVM Path A vs. Path B parity.
 */
object SbobFiveActRunner {
    private const val DEAD_GADGET_CLASS = "com.acme.orders.gadget.DeadSupportDiagnosticGadget"
    private const val DEAD_GADGET_INTERNAL = "com/acme/orders/gadget/DeadSupportDiagnosticGadget"

    fun runAll(
        workDir: Path,
        agentBundleJar: Path,
    ): FiveActReport {
        require(Files.isRegularFile(agentBundleJar)) { "Missing built agent JAR: $agentBundleJar" }
        val act1Dir = Files.createDirectories(workDir.resolve("act1-build"))
        val (sealResult, sealedJar) = runAct1BuildAndSeal(act1Dir)
        val act1 =
            Act1Summary(
                sealedJarPath = sealedJar,
                allowedClassCount = sealResult.callGraph.reachableClasses.size,
                deadGadgetPruned = DEAD_GADGET_INTERNAL !in sealResult.callGraph.reachableClasses,
                absentAndDeniedEffects = sealResult.jvmProfile.processEffects.absentAndDenied,
                steadyStateDrops = sealResult.jvmProfile.processEffects.steadyStatePostStartupDrop,
                discoveredEndpoints = sealResult.baseProfile.spec.endpoints
                    .map { it.endpoint },
            )
        val act2 = runAct2FailClosedGates(Files.createDirectories(workDir.resolve("act2-gates")), sealedJar)
        val act3 = runAct3LiveJavaAgent(Files.createDirectories(workDir.resolve("act3-agent")), agentBundleJar, sealedJar)
        val act4 = runAct4SpringTwoStageRatchet(act1Dir, sealedJar, sealResult.jvmProfile)
        val act5 = runAct5AiEnclaveAndGraalVm(Files.createDirectories(workDir.resolve("act5-graalvm")), sealResult)
        return FiveActReport(act1 = act1, act2 = act2, act3 = act3, act4 = act4, act5 = act5)
    }

    private fun runAct1BuildAndSeal(dir: Path): Pair<GeneratorResult, Path> {
        val rawJar = DemoFixtureBuilder.buildRealisticOrderServiceJar(dir.resolve("order-service-raw.jar"))
        val sealedJar = dir.resolve("order-service-sealed.jar")
        val options =
            GeneratorOptions(
                profileName = "order-ai-service",
                containerJarPath = "/app/order-service.jar",
                assertVendor = true,
                waivers =
                    SbobWaivers(
                        waivers =
                            listOf(
                                SbobWaivers.WaiverEntry(
                                    id = "DEMO-AGENT-POISON-LOADCLASS-01",
                                    caller = "com/acme/orders/OrderApplication#main([Ljava/lang/String;)V",
                                    escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                                    declaredEffects = emptySet(),
                                    justification = "Demo-only ClassLoader.loadClass poison probe exercising SbobClassFileTransformer in Act 3",
                                    expiresOnUtc = "2028-12-31",
                                ),
                            ),
                    ),
            )
        val result = JarSealer.sealFatJar(rawJar, sealedJar, options)
        check(DEAD_GADGET_INTERNAL !in result.callGraph.reachableClasses) {
            "Expected dead RCE gadget to be pruned from C_AOT"
        }
        check(JvmEffect.JVM_EFFECT_PROCESS_EXEC in result.jvmProfile.processEffects.absentAndDenied) {
            "Expected PROCESS_EXEC to be marked absentAndDenied"
        }
        return result to sealedJar
    }

    private fun runAct2FailClosedGates(
        dir: Path,
        sealedJar: Path,
    ): Act2Summary {
        val unboundJar = DemoFixtureBuilder.buildReflectivePluginJar(dir.resolve("unbound.jar"), annotated = false)
        val unboundEx =
            runCatching { SbobGenerator.analyze(FatJarUniverse.open(unboundJar)) }
                .exceptionOrNull() as? SbobFailureException
                ?: error("Expected ERR_UNBOUND_REFLECTION_OR_ESCAPE on unannotated Class.forName(var)")
        check(unboundEx.exitCode == ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE) {
            "Expected Exit Code 14, got ${unboundEx.exitCode}"
        }

        val boundJar = DemoFixtureBuilder.buildReflectivePluginJar(dir.resolve("bound.jar"), annotated = true)
        val boundResult = SbobGenerator.analyze(FatJarUniverse.open(boundJar))
        val boundOk = "com/acme/plugin/StripePaymentPlugin" in boundResult.callGraph.reachableClasses

        val tamperedAllow = DemoFixtureBuilder.rewriteZip(
            source = sealedJar,
            dest = dir.resolve("tampered-allow.jar"),
        ) { entries ->
            entries[SbobSealManifest.PATH_CLASSES_ALLOW] = "com/evil/InjectedGadget\n".toByteArray(StandardCharsets.UTF_8)
        }
        val allowEx =
            runCatching { SealVerifier.loadVerifiedFatJar(tamperedAllow) }
                .exceptionOrNull() as? SbobFailureException
                ?: error("Expected tamper verification failure on mutated sbob-classes.allow")

        val smuggledEntry = DemoFixtureBuilder.rewriteZip(
            source = sealedJar,
            dest = dir.resolve("smuggled-entry.jar"),
        ) { entries ->
            entries["META-INF/sbob/smuggled.txt"] = "unauthorized".toByteArray(StandardCharsets.UTF_8)
        }
        val smuggleEx =
            runCatching { SealVerifier.loadVerifiedFatJar(smuggledEntry) }
                .exceptionOrNull() as? SbobFailureException
                ?: error("Expected tamper verification failure on extra entry inside META-INF/sbob/")

        return Act2Summary(
            unboundEscapeExitCode = unboundEx.exitCode,
            unboundWitnessLastHop = unboundEx.witnessChain.lastOrNull().orEmpty(),
            boundReflectionSucceeded = boundOk,
            allowlistTamperExitCode = allowEx.exitCode,
            closedSetSmuggleExitCode = smuggleEx.exitCode,
        )
    }

    private fun runAct3LiveJavaAgent(
        dir: Path,
        agentJar: Path,
        sealedJar: Path,
    ): Act3Summary {
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val ok = runChildJvm(javaBin, agentJar, emptyList(), sealedJar, listOf("hello"))
        check(ok.first == 0 && "APP_OK" in ok.second) {
            "Expected APP_OK exit 0 under live agent, got exit=${ok.first} stdout=${ok.second} stderr=${ok.third}"
        }

        val poison = runChildJvm(javaBin, agentJar, emptyList(), sealedJar, listOf("--load-dead-gadget", DEAD_GADGET_CLASS))
        val poisonBlocked = poison.first == 0 && "POISON_BLOCKED" in poison.second && "POISON_CLASS" in poison.third
        check(poisonBlocked) {
            "Expected POISON_BLOCKED on pruned dead gadget, got exit=${poison.first} stdout=${poison.second} stderr=${poison.third}"
        }

        val aotOff = runChildJvm(javaBin, agentJar, listOf("-Dspring.aot.enabled=false"), sealedJar)
        val fileWriter = runChildJvm(javaBin, agentJar, listOf("-Xlog:gc*:file=${dir.resolve("gc.log")}"), sealedJar)
        val aotCache = runChildJvm(javaBin, agentJar, listOf("-XX:AOTCache=${dir.resolve("app.aot")}"), sealedJar)
        return Act3Summary(
            normalLaunchExitCode = ok.first,
            poisonClassBlocked = poisonBlocked,
            aotDisabledExitCode = aotOff.first,
            fileWriterFlagExitCode = fileWriter.first,
            aotCacheFlagExitCode = aotCache.first,
        )
    }

    private fun runAct4SpringTwoStageRatchet(
        workDir: Path,
        sealedJar: Path,
        profile: SbobJvmProfile,
    ): Act4Summary {
        val epollJar = workDir.resolve("epoll-phase0-lib.jar")
        ZipFile(sealedJar.toFile()).use { zf ->
            val entry = requireNotNull(zf.getEntry("BOOT-INF/lib/netty-transport-native-epoll.jar"))
            zf.getInputStream(entry).use { Files.copy(it, epollJar, java.nio.file.StandardCopyOption.REPLACE_EXISTING) }
        }
        return java.net.URLClassLoader(arrayOf(epollJar.toUri().toURL()), SbobFiveActRunner::class.java.classLoader).use { launchedLoader ->
            val backend = RecordingDemoBackend()
            val runtimeContext = SbobRuntimeContext(profile = profile, haltOnFailure = false, backend = backend)

            val rootContext = AnnotationConfigApplicationContext().apply { classLoader = launchedLoader }
            val childMgmt = AnnotationConfigApplicationContext()
            childMgmt.parent = rootContext
            childMgmt.registerBean("childRatchet", SbobStageK1RatchetListener::class.java, Supplier { SbobStageK1RatchetListener(runtimeContext) })
            childMgmt.refresh()
            childMgmt.publishEvent(
                ApplicationReadyEvent(SpringApplication(), emptyArray(), childMgmt, Duration.ZERO),
            )
            val childPremature = runtimeContext.stageK1Receipt() != null

            rootContext.registerBean(SbobRuntimeContext::class.java, Supplier { runtimeContext })
            rootContext.registerBean(SbobStageK1RatchetListener::class.java, Supplier { SbobStageK1RatchetListener(runtimeContext) })
            rootContext.refresh()
            check(runtimeContext.stageK1Receipt() == null) { "Stage K1 must not engage before ApplicationReadyEvent" }

            val listener = rootContext.getBean(SbobStageK1RatchetListener::class.java)
            val highestPrecedence = listener.order == Ordered.HIGHEST_PRECEDENCE
            rootContext.publishEvent(
                ApplicationReadyEvent(SpringApplication(), emptyArray(), rootContext, Duration.ZERO),
            )
            val firstReceipt = checkNotNull(runtimeContext.stageK1Receipt()) { "Expected Stage K1 receipt after ApplicationReadyEvent" }
            val secondReceipt = listener.ratchetRootContext(rootContext)
            val idempotent = firstReceipt == secondReceipt && backend.events.size == 2

            val eventsSnapshot = backend.events.toList()
            childMgmt.close()
            rootContext.close()
            Act4Summary(
                childRefreshPrematurelyRatcheted = childPremature,
                listenerOrderHighestPrecedence = highestPrecedence,
                phase0PreInitCount = profile.classUniverse.phase0PreInitClasses.size,
                ratchetIdempotent = idempotent,
                stageK1KernelEvents = eventsSnapshot,
            )
        }
    }

    private fun runAct5AiEnclaveAndGraalVm(
        dir: Path,
        sealResult: GeneratorResult,
    ): Act5Summary {
        val aiTool =
            sealResult.jvmProfile.scopedEntrypoints.first { it.triggerType == TriggerType.AI_TOOL }
        val retainsTcp = JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in sealResult.processEffects

        val nativeClassesDir = dir.resolve("native-classes")
        DemoFixtureBuilder.compilePreNativeClasses(nativeClassesDir)
        val explodedUniverse =
            ExplodedAotUniverse.openPreNativeClasspath(
                classesDirs = listOf(nativeClassesDir),
                dependencyJars = emptyList(),
                entryClass = "com/acme/nativeapp/NativeOrderApp",
            )
        val pointsToData =
            PointsToUniverseData(
                reachableClasses = setOf("com/acme/nativeapp/NativeOrderApp", "com/acme/nativeapp/NativeFileReader"),
                instantiatedTypes = setOf("com/acme/nativeapp/NativeOrderApp", "com/acme/nativeapp/NativeFileReader"),
                invokedMethods =
                    listOf(
                        PointsToMethodNode(
                            MethodSignature("com/acme/nativeapp/NativeOrderApp", "main", "([Ljava/lang/String;)V"),
                        ),
                        PointsToMethodNode(
                            MethodSignature("com/acme/nativeapp/NativeFileReader", "loadConfig", "()V"),
                            callers = setOf(MethodSignature("com/acme/nativeapp/NativeOrderApp", "main", "([Ljava/lang/String;)V")),
                        ),
                    ),
            )
        val snapshot = PointsToUniverseExtractor.fromUniverseData(pointsToData, explodedUniverse)
        val options = GeneratorOptions(nativeBinaryPath = "/app/order-service-native", assertVendor = true)
        val benchmark = RtaVsPointsToBenchmark.compare(explodedUniverse, snapshot, options)

        val nativeProfileYaml = sealResult.jvmProfile.copy(runtimeKind = RuntimeKind.GRAALVM_NATIVE).toYaml()
        val nativeBackend = RecordingDemoBackend()
        val _ = SbobNativeBootstrap.engageNativeStageK0(
            profileYaml = nativeProfileYaml,
            flagInput = StartupFlagCheckInput(emptyList()),
            haltOnFailure = false,
            backend = nativeBackend,
        )

        val act5Profile =
            sealResult.jvmProfile.copy(
                classUniverse = sealResult.jvmProfile.classUniverse.copy(phase0PreInitClasses = emptyList()),
            )
        val act5Context = SbobRuntimeContext(profile = act5Profile, haltOnFailure = false, backend = RecordingDemoBackend())
        val springApp = AnnotationConfigApplicationContext()
        springApp.environment.setActiveProfiles("prod")
        springApp.registerBean(SbobRuntimeContext::class.java, Supplier { act5Context })
        springApp.registerBean(SbobStageK1RatchetListener::class.java, Supplier { SbobStageK1RatchetListener(act5Context) })
        springApp.refresh()
        val _ = springApp.getBean(SbobStageK1RatchetListener::class.java).ratchetRootContext(springApp)

        var enclaveWorkerExecuted = false
        val enclaveExecutor =
            ContainedThreadEnclaveExecutor(
                threadInstaller = {
                    enclaveWorkerExecuted = true
                },
                threadNamePrefix = "sbob-demo-enclave-",
            )
        val dispatcher = SbobEnclaveDispatcher(act5Context, executor = enclaveExecutor)
        val enclaveOutput =
            dispatcher.execute(
                aiTool.id,
                Callable {
                    check(!Thread.currentThread().isVirtual) { "Demo enclave must execute on an ephemeral platform thread" }
                    "<b>ok</b>".replace("<b>", "").replace("</b>", "")
                },
            )
        springApp.close()

        return Act5Summary(
            aiToolId = aiTool.id,
            aiToolDeniedEffectCount = aiTool.deniedEffects.size,
            aiToolEnclaveDispatched = enclaveWorkerExecuted && aiTool.id in dispatcher.declaredEntrypointIds(),
            aiToolEnclaveOutput = enclaveOutput,
            processRetainsTcpConnect = retainsTcp,
            graalBenchmarkReport = benchmark,
            nativeStageK0Events = nativeBackend.events.toList(),
        )
    }

    private fun runChildJvm(
        javaBin: String,
        agentJar: Path,
        jvmFlags: List<String>,
        appJar: Path,
        appArgs: List<String> = emptyList(),
    ): Triple<Int, String, String> {
        val cmd =
            buildList {
                add(javaBin)
                add("-javaagent:$agentJar=kernelMode=dry-run")
                addAll(jvmFlags)
                add("-jar")
                add(appJar.toString())
                addAll(appArgs)
            }
        val proc = ProcessBuilder(cmd).start()
        val stdoutRef = java.util.concurrent.atomic.AtomicReference("")
        val stderrRef = java.util.concurrent.atomic.AtomicReference("")
        val stdoutThread =
            Thread.ofPlatform().daemon(true).name("sbob-demo-stdout").start {
                stdoutRef.set(proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8))
            }
        val stderrThread =
            Thread.ofPlatform().daemon(true).name("sbob-demo-stderr").start {
                stderrRef.set(proc.errorStream.readAllBytes().toString(StandardCharsets.UTF_8))
            }
        var interrupted = false
        try {
            try {
                proc.outputStream.close()
            } catch (_: java.io.IOException) {
                // Child may exit before stdin closes.
            }
            if (!proc.waitFor(30, TimeUnit.SECONDS)) {
                proc.destroyForcibly()
                proc.waitFor(5, TimeUnit.SECONDS)
                throw IllegalStateException("Timed out waiting for child JVM: $cmd")
            }
            stdoutThread.join(5_000)
            stderrThread.join(5_000)
            return Triple(proc.exitValue(), stdoutRef.get(), stderrRef.get())
        } catch (ex: InterruptedException) {
            interrupted = true
            proc.destroyForcibly()
            throw IllegalStateException("Interrupted waiting for child JVM: $cmd", ex)
        } finally {
            if (proc.isAlive) {
                proc.destroyForcibly()
            }
            try {
                proc.outputStream.close()
            } catch (_: java.io.IOException) {
            }
            try {
                proc.inputStream.close()
            } catch (_: java.io.IOException) {
            }
            try {
                proc.errorStream.close()
            } catch (_: java.io.IOException) {
            }
            if (stdoutThread.isAlive) {
                stdoutThread.interrupt()
                try {
                    stdoutThread.join(5_000)
                } catch (_: InterruptedException) {
                    interrupted = true
                }
            }
            if (stderrThread.isAlive) {
                stderrThread.interrupt()
                try {
                    stderrThread.join(5_000)
                } catch (_: InterruptedException) {
                    interrupted = true
                }
            }
            if (interrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private class RecordingDemoBackend : KernelEnforcementBackend {
        val events = mutableListOf<String>()

        override fun probeCapabilities(): KernelFeatureMatrix =
            KernelFeatureMatrix(
                seccompSupported = true,
                seccompTsyncSupported = true,
                seccompUserNotifSupported = true,
                landlockAbiVersion = 8,
            )

        override fun installProcessSeccomp(policy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>) {
            events.add("SECCOMP")
        }

        override fun applyProcessLandlockWriteAllowlist(
            writablePaths: Set<Path>,
            tsync: Boolean,
        ) {
            events.add("LANDLOCK:tsync=$tsync")
        }

        override fun applyProcessLandlockWriteAllowlist(
            writablePaths: Set<Path>,
            tsync: Boolean,
            denyExecute: Boolean,
            denyTcpBind: Boolean,
        ) {
            events.add("LANDLOCK:tsync=$tsync")
        }

        override fun applyPerTaskIoUringRestriction(allowConnect: Boolean) {
            events.add("IO_URING:$allowConnect")
        }

        override fun hasActiveIoUringSqPollThread(): Boolean = false
    }
}

private object DemoFixtureBuilder {
    fun buildRealisticOrderServiceJar(dest: Path): Path {
        val tmp = Files.createTempDirectory(dest.parent, "order-src-")
        val libClasses = compileSources(tmp, "libs", libStubSources())
        val libJarBytes = packageSimpleJar(libClasses)
        val appOut = compileSources(tmp, "app", orderAppSources(), extraClasspath = listOf(libClasses))

        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.orders.OrderApplication",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)

        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            putEntry(jos, "META-INF/MANIFEST.MF", manifest)
            putEntry(jos, "BOOT-INF/lib/netty-transport-native-epoll.jar", libJarBytes)
            putEntry(jos, "META-INF/native/libnetty_transport_native_epoll_x86_64.so", "ELF".toByteArray(StandardCharsets.UTF_8))
            val files = Files.walk(appOut).use { s -> s.filter { Files.isRegularFile(it) }.sorted().toList() }
            for (file in files) {
                val rel = appOut.relativize(file).invariantSeparatorsPathString
                val entryName = if (rel.startsWith("org/springframework/boot/loader/")) rel else "BOOT-INF/classes/$rel"
                putEntry(jos, entryName, Files.readAllBytes(file))
            }
        }
        return dest
    }

    fun buildReflectivePluginJar(
        dest: Path,
        annotated: Boolean,
    ): Path {
        val tmp = Files.createTempDirectory(dest.parent, if (annotated) "plugin-bound-" else "plugin-unbound-")
        val libs = compileSources(tmp, "libs", reflectiveAnnotationStub())
        val loaderSrc =
            if (annotated) {
                """
                package com.acme.plugin;
                import dev.mazewall.sbob.annotations.SbobReflectiveCaller;
                public final class PluginLoader {
                    @SbobReflectiveCaller(allowedTargets = { StripePaymentPlugin.class }, reason = "Closed SPI")
                    public static void loadPlugin(String name) throws Exception {
                        Class.forName(name);
                    }
                }
                """.trimIndent()
            } else {
                """
                package com.acme.plugin;
                public final class PluginLoader {
                    public static void loadPlugin(String name) throws Exception {
                        Class.forName(name);
                    }
                }
                """.trimIndent()
            }
        val appOut =
            compileSources(
                tmp,
                "app",
                mapOf(
                    "org/springframework/boot/loader/launch/JarLauncher.java" to minimalLauncherJava(),
                    "com/acme/plugin/StripePaymentPlugin.java" to "package com.acme.plugin; public final class StripePaymentPlugin {}",
                    "com/acme/plugin/PluginLoader.java" to loaderSrc,
                    "com/acme/plugin/PluginApp.java" to
                        """
                        package com.acme.plugin;
                        public final class PluginApp {
                            public static void main(String[] args) throws Exception {
                                PluginLoader.loadPlugin(args.length > 0 ? args[0] : "stripe");
                            }
                        }
                        """.trimIndent(),
                    "com/acme/plugin/PluginApp__ApplicationContextInitializer.java" to
                        "package com.acme.plugin; public final class PluginApp__ApplicationContextInitializer {}",
                ),
                extraClasspath = listOf(libs),
            )
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.plugin.PluginApp",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            putEntry(jos, "META-INF/MANIFEST.MF", manifest)
            if (annotated) {
                val metaJson =
                    """
                    {
                      "reflection": [
                        {
                          "type": "com.acme.plugin.StripePaymentPlugin",
                          "condition": { "typeReached": "com.acme.plugin.PluginLoader" }
                        }
                      ]
                    }
                    """.trimIndent()
                putEntry(jos, "META-INF/native-image/app/reachability-metadata.json", metaJson.toByteArray(StandardCharsets.UTF_8))
            }
            val files = Files.walk(appOut).use { s -> s.filter { Files.isRegularFile(it) }.sorted().toList() }
            for (file in files) {
                val rel = appOut.relativize(file).invariantSeparatorsPathString
                val entryName = if (rel.startsWith("org/springframework/boot/loader/")) rel else "BOOT-INF/classes/$rel"
                putEntry(jos, entryName, Files.readAllBytes(file))
            }
        }
        return dest
    }

    fun compilePreNativeClasses(outDir: Path) {
        val tmp = Files.createTempDirectory(outDir.parent, "prenative-src-")
        val _ = compileInto(
            tmp,
            outDir,
            mapOf(
                "com/acme/nativeapp/NativeOrderApp.java" to
                    """
                    package com.acme.nativeapp;
                    public final class NativeOrderApp {
                        public static void main(String[] args) throws Exception {
                            if (args.length > 99) {
                                NativeDeadExecBranch.runDiagnostic();
                            }
                            new NativeFileReader().loadConfig();
                        }
                    }
                    """.trimIndent(),
                "com/acme/nativeapp/NativeOrderApp__ApplicationContextInitializer.java" to
                    "package com.acme.nativeapp; public final class NativeOrderApp__ApplicationContextInitializer {}",
                "com/acme/nativeapp/NativeFileReader.java" to
                    """
                    package com.acme.nativeapp;
                    import java.nio.file.Files;
                    import java.nio.file.Path;
                    public final class NativeFileReader {
                        public void loadConfig() throws Exception {
                            Files.exists(Path.of("/etc/orders.yaml"));
                        }
                    }
                    """.trimIndent(),
                "com/acme/nativeapp/NativeDeadExecBranch.java" to
                    """
                    package com.acme.nativeapp;
                    public final class NativeDeadExecBranch {
                        public static void runDiagnostic() throws Exception {
                            new ProcessBuilder("true").start();
                        }
                    }
                    """.trimIndent(),
            ),
        )
    }

    fun rewriteZip(
        source: Path,
        dest: Path,
        mutator: (LinkedHashMap<String, ByteArray>) -> Unit,
    ): Path {
        val entries = LinkedHashMap<String, ByteArray>()
        ZipFile(source.toFile()).use { zf ->
            val enum = zf.entries()
            while (enum.hasMoreElements()) {
                val entry = enum.nextElement()
                if (!entry.isDirectory) {
                    entries[entry.name] = zf.getInputStream(entry).use { it.readAllBytes() }
                }
            }
        }
        mutator(entries)
        ZipOutputStream(Files.newOutputStream(dest)).use { zos ->
            for ((name, bytes) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return dest
    }

    private fun compileSources(
        workRoot: Path,
        tag: String,
        sources: Map<String, String>,
        extraClasspath: List<Path> = emptyList(),
    ): Path = compileInto(workRoot.resolve("$tag-src"), workRoot.resolve("$tag-classes"), sources, extraClasspath)

    private fun compileInto(
        srcDir: Path,
        outDir: Path,
        sources: Map<String, String>,
        extraClasspath: List<Path> = emptyList(),
    ): Path {
        Files.createDirectories(outDir)
        val written =
            sources.map { (rel, content) ->
                val target = srcDir.resolve(rel)
                Files.createDirectories(target.parent)
                Files.writeString(target, content, StandardCharsets.UTF_8)
                target
            }
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac is required for demo fixtures" }
        val args =
            buildList {
                add("-d")
                add(outDir.toString())
                if (extraClasspath.isNotEmpty()) {
                    add("-cp")
                    add(extraClasspath.joinToString(java.io.File.pathSeparator))
                }
            }
        compiler.getStandardFileManager(null, null, StandardCharsets.UTF_8).use { fm ->
            val ok = compiler.getTask(null, fm, null, args, null, fm.getJavaFileObjectsFromPaths(written)).call()
            check(ok) { "javac failed compiling fixture sources in $srcDir" }
        }
        return outDir
    }

    private fun packageSimpleJar(classesDir: Path): ByteArray {
        val baos = java.io.ByteArrayOutputStream()
        JarOutputStream(baos).use { jos ->
            val files = Files.walk(classesDir).use { s -> s.filter { Files.isRegularFile(it) }.sorted().toList() }
            for (file in files) {
                val rel = classesDir.relativize(file).invariantSeparatorsPathString
                putEntry(jos, rel, Files.readAllBytes(file))
            }
        }
        return baos.toByteArray()
    }

    private fun putEntry(
        jos: JarOutputStream,
        name: String,
        bytes: ByteArray,
    ) {
        jos.putNextEntry(JarEntry(name))
        jos.write(bytes)
        jos.closeEntry()
    }

    private fun libStubSources(): Map<String, String> =
        mapOf(
            "io/netty/channel/epoll/Epoll.java" to "package io.netty.channel.epoll; public final class Epoll {}",
            "io/netty/channel/epoll/EpollIoHandler.java" to
                "package io.netty.channel.epoll; public final class EpollIoHandler { public void process() {} }",
            "org/springframework/web/bind/annotation/RestController.java" to
                """
                package org.springframework.web.bind.annotation;
                import java.lang.annotation.*;
                @Retention(RetentionPolicy.RUNTIME)
                public @interface RestController {}
                """.trimIndent(),
            "org/springframework/web/bind/annotation/GetMapping.java" to
                """
                package org.springframework.web.bind.annotation;
                import java.lang.annotation.*;
                @Retention(RetentionPolicy.RUNTIME)
                public @interface GetMapping { String[] value() default {}; }
                """.trimIndent(),
            "org/springframework/ai/tool/annotation/Tool.java" to
                """
                package org.springframework.ai.tool.annotation;
                import java.lang.annotation.*;
                @Retention(RetentionPolicy.RUNTIME)
                public @interface Tool { String description() default ""; }
                """.trimIndent(),
        )

    private fun reflectiveAnnotationStub(): Map<String, String> =
        mapOf(
            "dev/mazewall/sbob/annotations/SbobReflectiveCaller.java" to
                """
                package dev.mazewall.sbob.annotations;
                import java.lang.annotation.*;
                @Retention(RetentionPolicy.CLASS)
                public @interface SbobReflectiveCaller {
                    Class<?>[] allowedTargets();
                    String reason() default "";
                }
                """.trimIndent(),
        )

    private fun orderAppSources(): Map<String, String> =
        mapOf(
            "org/springframework/boot/loader/launch/JarLauncher.java" to minimalLauncherJava(),
            "com/acme/orders/OrderApplication.java" to
                """
                package com.acme.orders;
                import com.acme.orders.ai.MarkdownSanitizerTool;
                import java.lang.invoke.MethodHandles;
                public final class OrderApplication {
                    public static void main(String[] args) throws Throwable {
                        if (args.length == 2 && "--load-dead-gadget".equals(args[0])) {
                            try {
                                Class<?> cls = OrderApplication.class.getClassLoader().loadClass(args[1]);
                                MethodHandles.lookup().ensureInitialized(cls);
                                System.out.println("UNEXPECTED_GADGET_LOADED");
                            } catch (ExceptionInInitializerError err) {
                                if (err.getCause() instanceof SecurityException) {
                                    System.out.println("POISON_BLOCKED");
                                    return;
                                }
                                throw err;
                            }
                            return;
                        }
                        String cleaned = new MarkdownSanitizerTool().clean("<b>ok</b>");
                        if (cleaned.isEmpty()) {
                            new OrderController().getOrder("1");
                        }
                        System.out.println("APP_OK");
                    }
                }
                """.trimIndent(),
            "com/acme/orders/OrderApplication__ApplicationContextInitializer.java" to
                """
                package com.acme.orders;
                import io.netty.channel.epoll.Epoll;
                import io.netty.channel.epoll.EpollIoHandler;
                public final class OrderApplication__ApplicationContextInitializer {
                    public void initialize(String[] cfg) {
                        if (cfg != null && cfg.length == 999) {
                            new Epoll();
                            new EpollIoHandler().process();
                        }
                    }
                }
                """.trimIndent(),
            "com/acme/orders/OrderController.java" to
                """
                package com.acme.orders;
                import org.springframework.web.bind.annotation.GetMapping;
                import org.springframework.web.bind.annotation.RestController;
                @RestController
                public final class OrderController {
                    @GetMapping("/api/v1/orders/{id}")
                    public String getOrder(String id) throws Exception {
                        return new OrderRepository().fetchOrder(id);
                    }
                }
                """.trimIndent(),
            "com/acme/orders/OrderRepository.java" to
                """
                package com.acme.orders;
                import java.net.Socket;
                public final class OrderRepository {
                    public String fetchOrder(String id) throws Exception {
                        if (id == null) {
                            try (Socket s = new Socket()) {
                                s.connect(null);
                            }
                        }
                        return "order-" + id;
                    }
                }
                """.trimIndent(),
            "com/acme/orders/ai/MarkdownSanitizerTool.java" to
                """
                package com.acme.orders.ai;
                import org.springframework.ai.tool.annotation.Tool;
                import java.util.function.Supplier;
                public final class MarkdownSanitizerTool {
                    @Tool(description = "Sanitize untrusted markdown in pure memory")
                    public String clean(String input) {
                        Supplier<String> op = () -> input == null ? "" : input.replace("<script>", "");
                        return op.get();
                    }
                }
                """.trimIndent(),
            "com/acme/orders/gadget/DeadSupportDiagnosticGadget.java" to
                """
                package com.acme.orders.gadget;
                public final class DeadSupportDiagnosticGadget {
                    public static void exec() throws Exception {
                        new ProcessBuilder("sh", "-c", "id").start();
                    }
                }
                """.trimIndent(),
        )

    private fun minimalLauncherJava(): String =
        """
        package org.springframework.boot.loader.launch;
        import java.io.InputStream;
        import java.lang.invoke.MethodHandles;
        import java.lang.invoke.MethodType;
        import java.nio.file.Path;
        import java.util.jar.JarEntry;
        import java.util.jar.JarFile;
        public final class JarLauncher {
            public static void main(String[] args) throws Throwable {
                Path jarPath = Path.of(JarLauncher.class.getProtectionDomain().getCodeSource().getLocation().toURI());
                String startClass;
                try (JarFile jf = new JarFile(jarPath.toFile())) {
                    startClass = jf.getManifest().getMainAttributes().getValue("Start-Class");
                }
                ClassLoader launched = new ClassLoader(ClassLoader.getPlatformClassLoader()) {
                    @Override
                    protected Class<?> findClass(String name) throws ClassNotFoundException {
                        String entryName = "BOOT-INF/classes/" + name.replace('.', '/') + ".class";
                        try (JarFile jf = new JarFile(jarPath.toFile())) {
                            JarEntry entry = jf.getJarEntry(entryName);
                            if (entry == null) {
                                throw new ClassNotFoundException(name);
                            }
                            try (InputStream is = jf.getInputStream(entry)) {
                                byte[] bytes = is.readAllBytes();
                                return defineClass(name, bytes, 0, bytes.length);
                            }
                        } catch (Exception ex) {
                            throw new ClassNotFoundException(name, ex);
                        }
                    }
                };
                Class<?> appClass = Class.forName(startClass, true, launched);
                MethodHandles.publicLookup()
                    .findStatic(appClass, "main", MethodType.methodType(void.class, String[].class))
                    .invokeExact(args);
            }
        }
        """.trimIndent()
}
