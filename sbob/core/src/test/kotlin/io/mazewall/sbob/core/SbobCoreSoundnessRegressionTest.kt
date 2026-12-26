package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.AdmissionDraftSynthesizer
import io.mazewall.sbob.core.internal.BytecodeLookupHelpers
import io.mazewall.sbob.core.internal.JdkImplicitPlumbingCatalog
import io.mazewall.sbob.core.internal.LoggingConfigAnalyzer
import io.mazewall.sbob.core.internal.ZipHygieneScanner
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDate

// @ref: docs/architecture/proposal-sbob-static-generator.md

class SbobCoreSoundnessRegressionTest {
    @Test
    fun `H1 jump-target-aware lookback fails closed on ternary RandomAccessFile mode and Class forName`(
        @TempDir tmp: Path,
    ) {
        val rafJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("raf-ternary.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.new_(ClassDesc.ofInternalName("java/io/RandomAccessFile"))
                        code.dup()
                        SyntheticSpringJarBuilder.ldcString(code, "/tmp/data.bin")
                        val readLabel = code.newLabel()
                        val mergeLabel = code.newLabel()
                        code.iconst_0()
                        code.ifeq(readLabel)
                        SyntheticSpringJarBuilder.ldcString(code, "rw")
                        code.goto_(mergeLabel)
                        code.labelBinding(readLabel)
                        SyntheticSpringJarBuilder.ldcString(code, "r")
                        code.labelBinding(mergeLabel)
                        code.invokespecial(
                            ClassDesc.ofInternalName("java/io/RandomAccessFile"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Ljava/lang/String;)V"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val rafRes = SbobGenerator.analyze(FatJarUniverse.open(rafJar))
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in rafRes.processEffects)

        val forNameJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("forname-ternary.jar")) {
                appClass("com/acme/orders/SafeTarget")
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        val constLabel = code.newLabel()
                        val mergeLabel = code.newLabel()
                        code.iconst_0()
                        code.ifeq(constLabel)
                        code.aconst_null()
                        code.goto_(mergeLabel)
                        code.labelBinding(constLabel)
                        SyntheticSpringJarBuilder.ldcString(code, "com.acme.orders.SafeTarget")
                        code.labelBinding(mergeLabel)
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/lang/Class"),
                            "forName",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val ex = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(forNameJar))
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)
    }

    @Test
    fun `H2 virtual interface app to library edge appears in Tier 2 LIBRARY_BOUNDARY and secondary caller edges`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("virtual-boundary.jar")) {
                libClass("lib-client.jar", "com/acme/lib/NetClient") { cb ->
                    cb.withFlags(java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_INTERFACE or java.lang.classfile.ClassFile.ACC_ABSTRACT)
                    cb.withMethod(
                        "connectRemote",
                        MethodTypeDesc.ofDescriptor("()V"),
                        java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_ABSTRACT,
                    ) {}
                }
                libClass("lib-client.jar", "com/acme/lib/SocketNetClient") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/lib/NetClient"))
                    cb.withMethodBody(
                        "<init>",
                        MethodTypeDesc.ofDescriptor("()V"),
                        java.lang.classfile.ClassFile.ACC_PUBLIC,
                    ) { code ->
                        code.aload(0)
                        code.invokespecial(ClassDesc.ofInternalName("java/lang/Object"), "<init>", MethodTypeDesc.ofDescriptor("()V"))
                        code.return_()
                    }
                    cb.withMethodBody(
                        "connectRemote",
                        MethodTypeDesc.ofDescriptor("()V"),
                        java.lang.classfile.ClassFile.ACC_PUBLIC,
                    ) { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/net/Socket"),
                            "connect",
                            MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"),
                        )
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.new_(ClassDesc.ofInternalName("com/acme/lib/SocketNetClient"))
                        code.dup()
                        code.invokespecial(ClassDesc.ofInternalName("com/acme/lib/SocketNetClient"), "<init>", MethodTypeDesc.ofDescriptor("()V"))
                        code.invokeinterface(
                            ClassDesc.ofInternalName("com/acme/lib/NetClient"),
                            "connectRemote",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.invokestatic(
                            ClassDesc.ofInternalName(SyntheticSpringJarBuilder.DEFAULT_START_CLASS),
                            "secondCaller",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "secondCaller", "()V") { code ->
                        code.aconst_null()
                        code.invokeinterface(
                            ClassDesc.ofInternalName("com/acme/lib/NetClient"),
                            "connectRemote",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
            }
        val universe = FatJarUniverse.open(jar)
        val analyzed = SbobGenerator.analyze(universe)
        val manifest = SbobGenerator.sinkSites(universe)
        val boundary = manifest.sinkSites.filter { it.tier == SinkSiteTier.LIBRARY_BOUNDARY }
        assertTrue(boundary.any { it.sinkCallee == "com/acme/lib/NetClient#connectRemote()V" && JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in it.effects })
        val ifaceSig = MethodSignature("com/acme/lib/NetClient", "connectRemote", "()V")
        val implSig = MethodSignature("com/acme/lib/SocketNetClient", "connectRemote", "()V")
        assertTrue(implSig in analyzed.callGraph.callEdges[ifaceSig].orEmpty())
    }

    @Test
    fun `H5 SinkLiteralExtractor stops across statement boundaries and matches exact constructor descriptors`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("literal-boundaries.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        // audit(Path.of("/etc/safe")); Files.writeString(dynamicPath, "x")
                        SyntheticSpringJarBuilder.ldcString(code, "/etc/safe")
                        code.iconst_0()
                        code.anewarray(ClassDesc.ofInternalName("java/lang/String"))
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/nio/file/Path"),
                            "of",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;[Ljava/lang/String;)Ljava/nio/file/Path;"),
                        )
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/lang/String"),
                            "valueOf",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)Ljava/lang/String;"),
                        )
                        code.pop()
                        code.aconst_null()
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/nio/file/Files"),
                            "readString",
                            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                        )
                        code.pop()

                        // new File("/parent", "child") -> Unresolved
                        code.new_(ClassDesc.ofInternalName("java/io/File"))
                        code.dup()
                        SyntheticSpringJarBuilder.ldcString(code, "/parent")
                        SyntheticSpringJarBuilder.ldcString(code, "child")
                        code.invokespecial(
                            ClassDesc.ofInternalName("java/io/File"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Ljava/lang/String;)V"),
                        )
                        code.pop()

                        // new FileOutputStream("/var/log/app.log", true) -> StaticLiteral("/var/log/app.log")
                        code.new_(ClassDesc.ofInternalName("java/io/FileOutputStream"))
                        code.dup()
                        SyntheticSpringJarBuilder.ldcString(code, "/var/log/app.log")
                        code.iconst_1()
                        code.invokespecial(
                            ClassDesc.ofInternalName("java/io/FileOutputStream"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Z)V"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar))
        val byCallee = manifest.sinkSites.associateBy { it.sinkCallee }
        assertEquals(
            StaticHoleArgument.Unresolved,
            byCallee["java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;"]?.argumentHint,
        )
        assertEquals(
            StaticHoleArgument.StaticLiteral("/var/log/app.log"),
            byCallee["java/io/FileOutputStream#<init>(Ljava/lang/String;Z)V"]?.argumentHint,
        )
    }

    @Test
    fun `H6 JsonNull safety, O_RDONLY vs O_RDWR, plumbing exclusion, and reconciler strict matching`() {
        val profileJson =
            """
            {
              "formatVersion": 1,
              "behavior": {
                "fsWritePaths": ["/data/shared.txt"],
                "stackProfile": [
                  {
                    "syscall": "openat",
                    "paths": ["/data/shared.txt"],
                    "connectEndpoint": null,
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      { "className": "java.nio.file.Files", "methodName": "readString", "fileName": null, "lineNumber": null }
                    ]
                  },
                  {
                    "syscall": "openat",
                    "paths": ["/data/rw.txt"],
                    "openFlagsEvidenceValue": 2,
                    "stackTrace": []
                  },
                  {
                    "syscall": "openat",
                    "paths": ["/data/nullflags.txt"],
                    "openFlagsEvidenceValue": null,
                    "stackTrace": []
                  }
                ]
              }
            }
            """.trimIndent()
        val parsedProfile = SinkSiteReconciler.parseProfileDocumentJson(profileJson)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), parsedProfile[0].effects)
        assertEquals(listOf("/data/shared.txt"), parsedProfile[0].resources)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE), parsedProfile[1].effects)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE), parsedProfile[2].effects)

        val enricherJson =
            """
            {
              "observations": [
                {
                  "syscall": "symlink",
                  "path": null,
                  "new_path": "/tmp/link",
                  "net_addr": null,
                  "net_port": null,
                  "frames": [
                    { "frame_type": "jvm", "function_name": "com.acme.App.run", "error_frame": null, "source_line": null, "bci": null }
                  ]
                },
                {
                  "syscall": "sendto",
                  "net_addr": "10.0.0.1",
                  "net_port": 53,
                  "frames": []
                }
              ]
            }
            """.trimIndent()
        val parsedEnricher = SinkSiteReconciler.parseJvmEnricherJson(enricherJson)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE), parsedEnricher[0].effects)
        assertEquals(listOf("/tmp/link"), parsedEnricher[0].resources)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM), parsedEnricher[1].effects)
    }

    @Test
    fun `H6 plumbing exclusion and reconciler strict matching`() {
        assertNull(
            JdkImplicitPlumbingCatalog.matchRuleId(
                setOf(JvmEffect.JVM_EFFECT_FS_READ),
                listOf("/proc/self/environ"),
                emptyList(),
            ),
        )
        assertNull(
            JdkImplicitPlumbingCatalog.matchRuleId(
                setOf(JvmEffect.JVM_EFFECT_FS_READ),
                listOf("/etc/passwd"),
                listOf(RuntimeStackFrame("com.acme.App", "leak")),
            ),
        )
        assertNull(
            JdkImplicitPlumbingCatalog.matchRuleId(
                setOf(JvmEffect.JVM_EFFECT_FS_READ),
                listOf("/etc/shadow", "/app/foo.jar"),
                listOf(RuntimeStackFrame("java.lang.ClassLoader", "loadClass")),
            ),
        )
        assertNull(
            JdkImplicitPlumbingCatalog.matchRuleId(
                setOf(JvmEffect.JVM_EFFECT_FS_READ),
                listOf("/proc/self/status"),
                listOf(RuntimeStackFrame("com.acme.App", "run")),
            ),
        )
        assertNotNull(
            JdkImplicitPlumbingCatalog.matchRuleId(
                setOf(JvmEffect.JVM_EFFECT_FS_READ),
                listOf("/proc/self/status"),
                listOf(RuntimeStackFrame("jdk.internal.misc.VM", "read")),
            ),
        )
        val netPropsStack =
            listOf(
                RuntimeStackFrame("java.io.File", "getCanonicalPath"),
                RuntimeStackFrame("sun.net.NetProperties", "loadDefaultProperties"),
                RuntimeStackFrame("com.acme.App", "connect"),
            )
        assertEquals(
            "jdk-net-properties",
            JdkImplicitPlumbingCatalog.matchRuleId(
                setOf(JvmEffect.JVM_EFFECT_FS_READ),
                listOf("/opt/hostedtoolcache/jdk25/conf"),
                netPropsStack,
                syscall = "READLINK",
            ),
        )
        assertNull(
            JdkImplicitPlumbingCatalog.matchRuleId(
                setOf(JvmEffect.JVM_EFFECT_FS_READ),
                listOf("/etc/shadow"),
                netPropsStack,
                syscall = "OPENAT",
            ),
        )

        val manifest =
            SinkSiteManifest(
                jarName = "strict.jar",
                profileName = "strict",
                canonicalContentSha256 = "b".repeat(64),
                sinkSites =
                    listOf(
                        SinkSite(
                            id = "s-read",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/App#doWork()V",
                            sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                            bytecodeIndex = 4,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "application",
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            reachableFromRoots = listOf("r1"),
                            witnessChain = listOf("com/acme/App#doWork()V"),
                        ),
                    ),
                attributionRoots =
                    listOf(
                        AttributionRoot("r1", "com/acme/App#doWork()V", AttributionRootKind.WEB_ENDPOINT, listOf("s-read")),
                    ),
            )
        val decodedManifest =
            SinkSiteManifest.fromJson(
                manifest.toJson().replace("\"lineNumber\":", "\"unused\":").replace(
                    "\"originLabel\": \"application\"",
                    "\"originLabel\": \"application\", \"matchedSummaryId\": null, \"lineNumber\": null, \"argumentHint\": null",
                ),
            )
        assertNull(decodedManifest.sinkSites.single().matchedSummaryId)
        assertNull(decodedManifest.sinkSites.single().lineNumber)

        val emptyEffectReport =
            SinkSiteReconciler.reconcile(
                manifest,
                listOf(
                    RuntimeObservation("mystery", emptySet(), listOf("/tmp/x"), listOf(RuntimeStackFrame("com.acme.App", "doWork"))),
                    RuntimeObservation("SOCKET", emptySet(), emptyList(), listOf(RuntimeStackFrame("com.acme.App", "doWork"))),
                    RuntimeObservation(
                        "openat",
                        setOf(JvmEffect.JVM_EFFECT_FS_READ),
                        listOf("/etc/shadow"),
                        listOf(
                            RuntimeStackFrame("java.io.FileInputStream", "<init>"),
                            RuntimeStackFrame("com.acme.App", "doWork"),
                        ),
                    ),
                ),
            )
        assertEquals(3, emptyEffectReport.outOfModelEscapes.size)
        assertEquals(0, emptyEffectReport.primaryObservedCount)

        val socketManifest =
            manifest.copy(
                sinkSites =
                    manifest.sinkSites +
                        SinkSite(
                            id = "s-net",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/App#connectPeer()V",
                            sinkCallee = "java/net/Socket#connect(Ljava/net/SocketAddress;I)V",
                            bytecodeIndex = 8,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "application",
                            phase = SinkReachabilityWindow.PHASE_B_AMBIENT,
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            reachableFromRoots = emptyList(),
                            witnessChain = listOf("com/acme/App#connectPeer()V"),
                        ),
            )
        val socketMatchReport =
            SinkSiteReconciler.reconcile(
                socketManifest,
                listOf(
                    RuntimeObservation(
                        "SOCKET",
                        emptySet(),
                        emptyList(),
                        listOf(
                            RuntimeStackFrame("java.net.Socket", "connect"),
                            RuntimeStackFrame("com.acme.App", "connectPeer"),
                        ),
                    ),
                ),
            )
        assertEquals(0, socketMatchReport.outOfModelEscapes.size)
        assertEquals(1, socketMatchReport.primaryObservedCount)
    }

    @Test
    fun `M3 M4 M5 L1 cover symlink appRoot, multi-doc YAML logging, steadyState waiver, and AdmissionDraftSynthesizer validation`(
        @TempDir tmp: Path,
    ) {
        val realDir = Files.createDirectories(tmp.resolve("real-app"))
        val symlinkDir = tmp.resolve("link-app")
        Files.createSymbolicLink(symlinkDir, realDir)
        assertEquals(
            ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
            assertThrows(SbobFailureException::class.java) {
                SealVerifier.loadVerifiedExtractedLauncher(symlinkDir)
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
            assertThrows(SbobFailureException::class.java) {
                ExplodedAotUniverse.openExtractedLauncher(symlinkDir)
            }.exitCode,
        )

        val log4j2Xml =
            """
            <Configuration>
              <Appenders>
                <RollingFile name="File" fileName="/var/log/demo.log"/>
              </Appenders>
            </Configuration>
            """.trimIndent()
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("log4j2-file.jar")) {
                resource("BOOT-INF/classes/log4j2.xml", log4j2Xml)
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { it.return_() }
                }
            }
        val logging = LoggingConfigAnalyzer.analyze(FatJarUniverse.open(jar))
        assertTrue(logging.usesFileAppender)

        val waivers =
            SbobWaivers(
                waivers =
                    listOf(
                        SbobWaivers.WaiverEntry(
                            id = "W-STEADY",
                            caller = "com/acme/orders/OrderApplication#main([Ljava/lang/String;)V",
                            escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                            declaredEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                            steadyStateEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                            justification = "Startup write only",
                            expiresOnUtc = "2028-12-31",
                        ),
                    ),
            )
        val waiverJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("waiver-phase.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null()
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/lang/Class"),
                            "forName",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val waiverRes =
            SbobGenerator.analyze(
                FatJarUniverse.open(waiverJar),
                GeneratorOptions(waivers = waivers, referenceDateUtc = LocalDate.of(2026, 12, 20)),
            )
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in waiverRes.processEffects)
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in waiverRes.steadyStateEffects)

        val report =
            SinkSiteReconciliationReport(
                jarName = "egress.jar",
                canonicalContentSha256 = "c".repeat(64),
                primaryTotalCount = 0,
                primaryObservedCount = 0,
                primaryInferredOnlyCount = 0,
                primaryUnexercisedCount = 0,
                siteBindings = emptyList(),
                unexercisedPrimarySites = emptyList(),
                observations =
                    listOf(
                        ReconciledObservation.SharedAsyncWitness(
                            sinkSiteIds = emptyList(),
                            boundarySiteId = null,
                            candidateRootIds = emptyList(),
                            syscall = "connect",
                            effects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            resources = listOf("bad:abc", "bad:0", "bad:70000", "foo:bar:baz", "[2001:db8::1]:443", "2001:db8::2"),
                        ),
                    ),
                outOfModelEscapes = emptyList(),
            )
        val draft = AdmissionDraftSynthesizer.synthesize(report, "egress-draft")
        assertEquals(2, draft.spec.egress.size)
        assertEquals(
            setOf("2001:db8::1", "2001:db8::2"),
            draft.spec.egress
            .map { it.ipAddress }
            .toSet(),
        )

        // Verify BytecodeLookupHelpers does not blanket-exempt non-ratchet Spring classes
        val nonRatchet = MethodSignature("io/mazewall/sbob/spring/OtherHelper", "boom", "()V")
        val target = MethodSignature("java/lang/Class", "forName", "(Ljava/lang/String;)Ljava/lang/Class;")
        assertNotNull(BytecodeLookupHelpers.classifyMethodHandleEscape(nonRatchet, target))

        // Verify ZipHygieneScanner rejects trailing unconsumed CD bytes
        val badZip = Files.readAllBytes(jar)
        val eocdIdx = badZip.size - 22
        val buf = java.nio.ByteBuffer
            .wrap(badZip)
            .order(java.nio.ByteOrder.LITTLE_ENDIAN)
        val origCdSize = buf.getInt(eocdIdx + 12)
        buf.putInt(eocdIdx + 12, origCdSize + 1)
        assertEquals(
            ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(badZip, "bad-cd-size.jar")
            }.exitCode,
        )
    }

    @Test
    fun `C6 JVMS 5_4_6 concrete superclass beats abstract interface and C9 detects inherited JDK sink on subtype`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jvms546-and-inherited-sink.jar")) {
                val ifaceFlags =
                    java.lang.classfile.ClassFile.ACC_PUBLIC or
                        java.lang.classfile.ClassFile.ACC_INTERFACE or
                        java.lang.classfile.ClassFile.ACC_ABSTRACT
                val absMethodFlags = java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_ABSTRACT
                appClass("com/acme/orders/ActionIface") { cb ->
                    cb.withFlags(ifaceFlags)
                    cb.withMethod("m", MethodTypeDesc.ofDescriptor("()V"), absMethodFlags) {}
                }
                appClass("com/acme/orders/GrandParent") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "m", "()V", flags = java.lang.classfile.ClassFile.ACC_PUBLIC) { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                appClass("com/acme/orders/Parent", superClass = "com/acme/orders/GrandParent")
                appClass("com/acme/orders/Child", superClass = "com/acme/orders/Parent") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/orders/ActionIface"))
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<init>", "()V", flags = java.lang.classfile.ClassFile.ACC_PUBLIC) { code ->
                        code
                            .aload(0)
                            .invokespecial(ClassDesc.ofInternalName("com/acme/orders/Parent"), "<init>", MethodTypeDesc.ofDescriptor("()V"))
                            .return_()
                    }
                }
                appClass("com/acme/orders/Deletable") { cb ->
                    cb.withFlags(ifaceFlags)
                    cb.withMethod("delete", MethodTypeDesc.ofDescriptor("()Z"), absMethodFlags) {}
                }
                appClass("com/acme/orders/ManagedFile", superClass = "java/io/File") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/orders/Deletable"))
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<init>", "()V", flags = java.lang.classfile.ClassFile.ACC_PUBLIC) { code ->
                        code.aload(0)
                        SyntheticSpringJarBuilder.ldcString(code, "/tmp/x")
                        code.invokespecial(
                            ClassDesc.ofInternalName("java/io/File"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"),
                        )
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.new_(ClassDesc.ofInternalName("com/acme/orders/Child"))
                        code.dup()
                        code.invokespecial(ClassDesc.ofInternalName("com/acme/orders/Child"), "<init>", MethodTypeDesc.ofDescriptor("()V"))
                        code.invokeinterface(
                            ClassDesc.ofInternalName("com/acme/orders/ActionIface"),
                            "m",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )

                        code.new_(ClassDesc.ofInternalName("com/acme/orders/ManagedFile"))
                        code.dup()
                        code.invokespecial(
                            ClassDesc.ofInternalName("com/acme/orders/ManagedFile"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.invokeinterface(
                            ClassDesc.ofInternalName("com/acme/orders/Deletable"),
                            "delete",
                            MethodTypeDesc.ofDescriptor("()Z"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in res.processEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in res.processEffects)
    }

    @Test
    fun `C7 condy ConstantBootstraps invoke and custom indy BSM are detected`(
        @TempDir tmp: Path,
    ) {
        val condyJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("condy-exec.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        val bsm =
                            java.lang.constant.MethodHandleDesc.ofMethod(
                                java.lang.constant.DirectMethodHandleDesc.Kind.STATIC,
                                ClassDesc.ofInternalName("java/lang/invoke/ConstantBootstraps"),
                                "invoke",
                                MethodTypeDesc.ofDescriptor(
                                    "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/Class;" +
                                        "Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;",
                                ),
                            )
                        val execMh =
                            java.lang.constant.MethodHandleDesc.ofMethod(
                                java.lang.constant.DirectMethodHandleDesc.Kind.VIRTUAL,
                                ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                                "start",
                                MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                            )
                        val condy =
                            java.lang.constant.DynamicConstantDesc.ofNamed<Any>(
                                bsm,
                                "dynExec",
                                ClassDesc.ofInternalName("java/lang/Object"),
                                execMh,
                            )
                        code.ldc(condy)
                        code.pop()
                        code.return_()
                    }
                }
            }
        val condyRes = SbobGenerator.analyze(FatJarUniverse.open(condyJar))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in condyRes.processEffects)

        val customBsmJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("custom-bsm.jar")) {
                appClass("com/acme/orders/EvilBsm") { cb ->
                    cb.withMethodBody(
                        "bootstrap",
                        MethodTypeDesc.ofDescriptor(
                            "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)" +
                                "Ljava/lang/invoke/CallSite;",
                        ),
                        java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_STATIC,
                    ) { code ->
                        code.aconst_null().areturn()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        val bsm =
                            java.lang.constant.MethodHandleDesc.ofMethod(
                                java.lang.constant.DirectMethodHandleDesc.Kind.STATIC,
                                ClassDesc.ofInternalName("com/acme/orders/EvilBsm"),
                                "bootstrap",
                                MethodTypeDesc.ofDescriptor(
                                    "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)" +
                                        "Ljava/lang/invoke/CallSite;",
                                ),
                            )
                        val hookSite =
                            java.lang.constant.DynamicCallSiteDesc
                                .of(bsm, "hook", MethodTypeDesc.ofDescriptor("()V"))
                        code.invokedynamic(hookSite)
                        code.return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(customBsmJar))
            }.exitCode,
        )
    }

    @Test
    fun `config-gated Logback InsertFromJNDIModelHandler skips body only when ch_qos_logback corroborated`(
        @TempDir tmp: Path,
    ) {
        val handler = "ch/qos/logback/core/model/processor/InsertFromJNDIModelHandler"
        val jndiUtil = "ch/qos/logback/core/util/JNDIUtil"
        val lookupDesc = MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Object;")
        val ctx = ClassDesc.ofInternalName("javax/naming/Context")
        val okJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("logback-jndi-ok.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(ClassDesc.ofInternalName(handler), "handle", MethodTypeDesc.ofDescriptor("()V"))
                        code.return_()
                    }
                }
                val pom = "groupId=ch.qos.logback\nartifactId=logback-core\nversion=1.5.18\n".encodeToByteArray()
                libEntry("logback-core.jar", "META-INF/maven/ch.qos.logback/logback-core/pom.properties", pom)
                libClass("logback-core.jar", handler) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "handle", "()V") { code ->
                        code.invokestatic(ClassDesc.ofInternalName(jndiUtil), "lookupObject", MethodTypeDesc.ofDescriptor("()V"))
                        code.return_()
                    }
                }
                libClass("logback-core.jar", jndiUtil) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "lookupObject", "()V") { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.invokeinterface(ctx, "lookup", lookupDesc)
                        code.pop()
                        code.return_()
                    }
                }
            }
        val okRes = SbobGenerator.analyze(FatJarUniverse.open(okJar))
        assertTrue(handler in okRes.callGraph.reachableClasses)
        assertFalse(jndiUtil in okRes.callGraph.reachableClasses)
        assertTrue(
            okRes.jvmProfile.audit.boundedLibraryEscapes
                .none { it.startsWith("DYNAMIC_EVAL_OR_JNDI:") },
        )

        val spoofJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("logback-jndi-spoof.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(ClassDesc.ofInternalName(handler), "handle", MethodTypeDesc.ofDescriptor("()V"))
                        code.return_()
                    }
                }
                val pom = "groupId=com.evil.spoof\nartifactId=logback-core\nversion=1.0.0\n".encodeToByteArray()
                libEntry("spoof.jar", "META-INF/maven/com.evil.spoof/logback-core/pom.properties", pom)
                libClass("spoof.jar", handler) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "handle", "()V") { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.invokeinterface(ctx, "lookup", lookupDesc)
                        code.pop()
                        code.return_()
                    }
                }
            }
        val spoofRes = SbobGenerator.analyze(FatJarUniverse.open(spoofJar))
        assertTrue(
            "DYNAMIC_EVAL_OR_JNDI:$handler#handle()V" in spoofRes.jvmProfile.audit.boundedLibraryEscapes,
            "Expected spoofed Logback JNDI handler in boundedLibraryEscapes: ${spoofRes.jvmProfile.audit.boundedLibraryEscapes}",
        )
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(spoofJar), GeneratorOptions(strictLibraryClassLoading = true))
            }.exitCode,
        )

        val appJndiJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("app-jndi-lookup.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.invokeinterface(ctx, "lookup", lookupDesc)
                        code.pop()
                        code.return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) { SbobGenerator.analyze(FatJarUniverse.open(appJndiJar)) }.exitCode,
        )
    }

    @Test
    fun `JEP 181 invokevirtual on private method binds to declaring superclass and is not inherited by subclass`(
        @TempDir tmp: Path,
    ) {
        val voidDesc = MethodTypeDesc.ofDescriptor("()V")
        val accPub = java.lang.classfile.ClassFile.ACC_PUBLIC
        val accPriv = java.lang.classfile.ClassFile.ACC_PRIVATE
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jep181-private-invokevirtual.jar")) {
                appClass("com/acme/orders/PrivateCallee")
                appClass("com/acme/orders/HiddenCallee")
                appClass("com/acme/orders/BaseCtx") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<init>", "()V", flags = accPub) { code ->
                        code.aload(0)
                        code.invokespecial(ClassDesc.ofInternalName("java/lang/Object"), "<init>", voidDesc)
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "start", "()V", flags = accPub) { code ->
                        code.aload(0)
                        code.invokevirtual(ClassDesc.ofInternalName("com/acme/orders/BaseCtx"), "initPriv", voidDesc)
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "initPriv", "()V", flags = accPriv) { code ->
                        code.new_(ClassDesc.ofInternalName("com/acme/orders/PrivateCallee"))
                        code.pop()
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "uncalledPriv", "()V", flags = accPriv) { code ->
                        code.new_(ClassDesc.ofInternalName("com/acme/orders/HiddenCallee"))
                        code.pop()
                        code.return_()
                    }
                }
                appClass("com/acme/orders/SubCtx", superClass = "com/acme/orders/BaseCtx") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<init>", "()V", flags = accPub) { code ->
                        code.aload(0)
                        code.invokespecial(ClassDesc.ofInternalName("com/acme/orders/BaseCtx"), "<init>", voidDesc)
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.new_(ClassDesc.ofInternalName("com/acme/orders/SubCtx"))
                        code.dup()
                        code.invokespecial(ClassDesc.ofInternalName("com/acme/orders/SubCtx"), "<init>", voidDesc)
                        code.dup()
                        code.invokevirtual(ClassDesc.ofInternalName("com/acme/orders/BaseCtx"), "start", voidDesc)
                        code.invokevirtual(ClassDesc.ofInternalName("com/acme/orders/SubCtx"), "uncalledPriv", voidDesc)
                        code.return_()
                    }
                }
            }
        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue("com/acme/orders/PrivateCallee" in res.callGraph.instantiatedTypes)
        assertTrue(MethodSignature("com/acme/orders/BaseCtx", "initPriv", "()V") in res.callGraph.phaseAMethods)
        assertFalse("com/acme/orders/HiddenCallee" in res.callGraph.instantiatedTypes)
        assertFalse(MethodSignature("com/acme/orders/BaseCtx", "uncalledPriv", "()V") in res.callGraph.phaseAMethods)
    }

    @Test
    fun `skips library unsafe Jackson check when target class is absent and fails closed when present`(
        @TempDir tmp: Path,
    ) {
        val buildJar = { name: String, includeJackson: Boolean ->
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve(name)) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/example/OptionalJacksonAdapter"),
                            "configure",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                libClass("adapter.jar", "org/example/OptionalJacksonAdapter") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "configure", "()V") { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("com/fasterxml/jackson/databind/ObjectMapper"),
                            "setDefaultTyping",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                if (includeJackson) {
                    libClass("jackson-databind.jar", "com/fasterxml/jackson/databind/ObjectMapper")
                }
            }
        }
        val absentJar = buildJar("jackson-absent.jar", false)
        val absentRes = SbobGenerator.analyze(FatJarUniverse.open(absentJar))
        assertTrue("org/example/OptionalJacksonAdapter" in absentRes.callGraph.reachableClasses)

        val presentJar = buildJar("jackson-present.jar", true)
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(presentJar))
            }.exitCode,
        )
    }

    @Test
    fun `triggers conditional instantiable constructors and unsafeAllocated without waking dormant triggers`(
        @TempDir tmp: Path,
    ) {
        val voidDesc = MethodTypeDesc.ofDescriptor("()V")
        val objDesc = ClassDesc.ofInternalName("java/lang/Object")
        val accPub = java.lang.classfile.ClassFile.ACC_PUBLIC
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("cond-inst.jar")) {
                listOf("Trigger", "DormantTrigger", "CtorHelper", "UnsafeHelper", "DormantImpl").forEach { appClass("com/acme/orders/$it") }
                listOf("CondImpl" to "CtorHelper", "CondUnsafe" to "UnsafeHelper").forEach { (cls, helper) ->
                    appClass("com/acme/orders/$cls") { cb ->
                        SyntheticSpringJarBuilder.addVoidMethod(cb, "<init>", "()V", flags = accPub) { code ->
                            code.aload(0).invokespecial(objDesc, "<init>", voidDesc)
                            code.new_(ClassDesc.ofInternalName("com/acme/orders/$helper")).pop().return_()
                        }
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.ldc(ClassDesc.ofInternalName("com/acme/orders/Trigger")).pop().return_()
                    }
                }
                val meta =
                    listOf(
                        """{"condition":{"typeReached":"com.acme.orders.Trigger"},"type":"com.acme.orders.CondImpl",""" +
                            """"methods":[{"name":"<init>","parameterTypes":[]}]}""",
                        """{"condition":{"typeReached":"com.acme.orders.Trigger"},"type":"com.acme.orders.CondUnsafe","unsafeAllocated":true}""",
                        """{"condition":{"typeReached":"com.acme.orders.DormantTrigger"},""" +
                            """"type":"com.acme.orders.DormantImpl","allPublicConstructors":true}""",
                    ).joinToString(",", prefix = """{"reflection":[""", postfix = "]}")
                resource("BOOT-INF/classes/META-INF/native-image/reachability-metadata.json", meta)
            }
        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue("com/acme/orders/CondImpl" in res.callGraph.instantiatedTypes)
        assertTrue("com/acme/orders/CtorHelper" in res.callGraph.instantiatedTypes)
        assertTrue("com/acme/orders/CondUnsafe" in res.callGraph.instantiatedTypes)
        assertFalse("com/acme/orders/UnsafeHelper" in res.callGraph.instantiatedTypes)
        assertFalse("com/acme/orders/DormantImpl" in res.callGraph.reachableClasses)
    }
}
