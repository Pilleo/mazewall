package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/architecture/security-model.md

class CorridorCompilationAdvisorTest {
    @Test
    fun `classifies observed read-only NIO corridors as MODE_B_LIVE_CANDIDATE with strict preconditions`() {
        val unresolvedSite =
            appSite(
                id = "site-unresolved",
                caller = "com/acme/ConfigController#read()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                roots = listOf("root-web"),
                hint = StaticHoleArgument.Unresolved,
            )
        val literalSite =
            appSite(
                id = "site-literal",
                caller = "com/acme/SecretLoader#load()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                roots = listOf("root-scope"),
                hint = StaticHoleArgument.StaticLiteral("/run/secrets/db_password"),
            )
        val manifest =
            manifestOf(
                sites = listOf(unresolvedSite, literalSite),
                roots =
                    listOf(
                        AttributionRoot(
                            id = "root-web",
                            method = "com/acme/ConfigController#read()V",
                            kind = AttributionRootKind.WEB_ENDPOINT,
                            reachableSinkSiteIds = listOf("site-unresolved"),
                            witnessesBySinkSiteId =
                                mapOf(
                                    "site-unresolved" to
                                        listOf(
                                            "com/acme/ConfigController#read()V",
                                            "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                                        ),
                                ),
                        ),
                        AttributionRoot(
                            id = "root-scope",
                            method = "com/acme/SecretLoader#load()V",
                            kind = AttributionRootKind.SBOB_SCOPE,
                            reachableSinkSiteIds = listOf("site-literal"),
                            witnessesBySinkSiteId =
                                mapOf(
                                    "site-literal" to
                                        listOf(
                                            "com/acme/SecretLoader#load()V",
                                            "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                                        ),
                                ),
                        ),
                    ),
            )
        val observations =
            listOf(
                openObservation(
                    resources = listOf("/etc/app/config.yaml"),
                    callerClass = "com.acme.ConfigController",
                    callerMethod = "read",
                    sinkClass = "java.nio.file.Files",
                    sinkMethod = "readString",
                ),
                openObservation(
                    resources = listOf("/run/secrets/db_password"),
                    callerClass = "com.acme.SecretLoader",
                    callerMethod = "load",
                    sinkClass = "java.nio.file.Files",
                    sinkMethod = "readString",
                ),
            )

        val report = SinkSiteReconciler.reconcile(manifest, observations)
        assertFalse(report.policyEligibility)
        assertFalse(report.governing)

        val unresolvedAdvice = report.enforcementAdvice.single { it.siteId == "site-unresolved" }
        assertEquals(EnforcementTargetRecommendation.MODE_B_LIVE_CANDIDATE, unresolvedAdvice.target)
        assertEquals(
            setOf(
                EnforcementPrecondition.TIER1_DENY_TARGET_ROOT,
                EnforcementPrecondition.CLOSED_BYTECODE_NO_NATIVE_ACE,
                EnforcementPrecondition.PLATFORM_THREAD_REQUIRED,
                EnforcementPrecondition.READ_ONLY_HELPER_ROOT_REQUIRED,
                EnforcementPrecondition.MANUAL_TARGET_REVIEW_REQUIRED,
            ),
            unresolvedAdvice.preconditions,
        )
        assertEquals(
            listOf(
                "com/acme/ConfigController#read()V",
                "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
            ),
            unresolvedAdvice.candidateCorridorChain,
        )

        val literalAdvice = report.enforcementAdvice.single { it.siteId == "site-literal" }
        assertEquals(EnforcementTargetRecommendation.MODE_B_LIVE_CANDIDATE, literalAdvice.target)
        assertEquals("/run/secrets/db_password", literalAdvice.staticLiteralHint)
        assertFalse(EnforcementPrecondition.MANUAL_TARGET_REVIEW_REQUIRED in literalAdvice.preconditions)
        assertTrue(EnforcementPrecondition.TIER1_DENY_TARGET_ROOT in literalAdvice.preconditions)
    }

    @Test
    fun `routes openat2-only witnesses away from MODE_B_LIVE_CANDIDATE`() {
        val site =
            appSite(
                id = "site-openat2",
                caller = "com/acme/ConfigController#read()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                roots = listOf("root-web"),
                hint = StaticHoleArgument.Unresolved,
            )
        val manifest =
            manifestOf(
                sites = listOf(site),
                roots =
                    listOf(
                        AttributionRoot(
                            id = "root-web",
                            method = "com/acme/ConfigController#read()V",
                            kind = AttributionRootKind.WEB_ENDPOINT,
                            reachableSinkSiteIds = listOf("site-openat2"),
                            witnessesBySinkSiteId =
                                mapOf(
                                    "site-openat2" to
                                        listOf(
                                            "com/acme/ConfigController#read()V",
                                            "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                                        ),
                                ),
                        ),
                    ),
            )
        val observation =
            RuntimeObservation(
                syscall = "openat2",
                effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                resources = listOf("/etc/app/config.yaml"),
                stackTrace =
                    listOf(
                        RuntimeStackFrame("java.nio.file.Files", "readString"),
                        RuntimeStackFrame("com.acme.ConfigController", "read"),
                    ),
            )

        val report = SinkSiteReconciler.reconcile(manifest, listOf(observation))
        val advice = report.enforcementAdvice.single { it.siteId == "site-openat2" }
        assertEquals(EnforcementTargetRecommendation.TIER1_LANDLOCK_ONLY, advice.target)
    }

    @Test
    fun `routes legacy IO, writes, sockets, AI tools, async witnesses, and native calls to PORTAL_ISOLATION_REQUIRED`() {
        val fisSite =
            appSite(
                id = "site-fis",
                caller = "com/acme/LegacyReader#open()V",
                callee = "java/io/FileInputStream#<init>(Ljava/lang/String;)V",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                roots = listOf("root-fis"),
            )
        val writeSite =
            appSite(
                id = "site-write",
                caller = "com/acme/Writer#save()V",
                callee = "java/nio/file/Files#writeString(Ljava/nio/file/Path;Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                roots = listOf("root-write"),
            )
        val socketSite =
            appSite(
                id = "site-socket",
                caller = "com/acme/HttpCaller#call()V",
                callee = "java/net/Socket#connect(Ljava/net/SocketAddress;I)V",
                effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                roots = listOf("root-socket"),
            )
        val aiToolSite =
            appSite(
                id = "site-ai",
                caller = "com/acme/AiReaderTool#read()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                roots = listOf("root-ai"),
            )
        val asyncSite =
            appSite(
                id = "site-async",
                caller = "com/acme/AsyncLoader#load()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                roots = listOf("root-async-scope"),
            )
        val nativeSite =
            appSite(
                id = "site-jni",
                caller = "com/acme/NativeDb#open()V",
                callee = "org/sqlite/core/NativeDB#_open_utf8(Ljava/lang/String;I)V",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                originKind = SinkOriginKind.JNI_WAIVER,
                roots = listOf("root-jni"),
            )
        val manifest =
            manifestOf(
                sites = listOf(fisSite, writeSite, socketSite, aiToolSite, asyncSite, nativeSite),
                roots =
                    listOf(
                        root("root-fis", "com/acme/LegacyReader#open()V", AttributionRootKind.WEB_ENDPOINT, "site-fis"),
                        root("root-write", "com/acme/Writer#save()V", AttributionRootKind.WEB_ENDPOINT, "site-write"),
                        root("root-socket", "com/acme/HttpCaller#call()V", AttributionRootKind.SBOB_SCOPE, "site-socket"),
                        root("root-ai", "com/acme/AiReaderTool#read()V", AttributionRootKind.AI_TOOL, "site-ai"),
                        root("root-async-scope", "com/acme/Entry#trigger()V", AttributionRootKind.WEB_ENDPOINT, "site-async"),
                        root("root-jni", "com/acme/NativeDb#open()V", AttributionRootKind.WEB_ENDPOINT, "site-jni"),
                    ),
            )
        val observations =
            listOf(
                openObservation(listOf("/var/legacy.dat"), "com.acme.LegacyReader", "open", "java.io.FileInputStream", "<init>"),
                RuntimeObservation(
                    syscall = "openat",
                    effects = setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                    resources = listOf("/var/out.txt"),
                    stackTrace =
                        listOf(
                            RuntimeStackFrame("java.nio.file.Files", "writeString"),
                            RuntimeStackFrame("com.acme.Writer", "save"),
                        ),
                ),
                RuntimeObservation(
                    syscall = "connect",
                    effects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                    resources = listOf("api.example.com:443"),
                    stackTrace =
                        listOf(
                            RuntimeStackFrame("java.net.Socket", "connect"),
                            RuntimeStackFrame("com.acme.HttpCaller", "call"),
                        ),
                ),
                openObservation(listOf("/var/doc.md"), "com.acme.AiReaderTool", "read", "java.nio.file.Files", "readString"),
                openObservation(listOf("/var/async.conf"), "com.acme.AsyncLoader", "load", "java.nio.file.Files", "readString"),
                RuntimeObservation(
                    syscall = "openat",
                    effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                    resources = listOf("/var/db.sqlite"),
                    stackTrace = listOf(RuntimeStackFrame("com.acme.NativeDb", "open")),
                ),
            )

        val report = SinkSiteReconciler.reconcile(manifest, observations)
        val byId = report.enforcementAdvice.associateBy { it.siteId }

        for (id in listOf("site-fis", "site-write", "site-socket", "site-ai", "site-async", "site-jni")) {
            val advice = checkNotNull(byId[id])
            assertEquals(EnforcementTargetRecommendation.PORTAL_ISOLATION_REQUIRED, advice.target, "Expected portal for $id")
            assertTrue(EnforcementPrecondition.SEPARATE_PROCESS_BOUNDARY_REQUIRED in advice.preconditions)
        }
        assertTrue(checkNotNull(byId["site-fis"]).rationale.contains("UnixNativeDispatcher"))
        assertTrue(checkNotNull(byId["site-fis"]).rationale.contains("libjava"))
    }

    @Test
    fun `handles TIER1_LANDLOCK_ONLY, unexercised states, escape precondition propagation, and serialization`() {
        val statSite =
            appSite(
                id = "site-stat",
                caller = "com/acme/Probe#exists()Z",
                callee = "java/nio/file/Files#exists(Ljava/nio/file/Path;[Ljava/nio/file/LinkOption;)Z",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                roots = listOf("root-stat"),
            )
        val startupObsSite =
            appSite(
                id = "site-startup-obs",
                caller = "com/acme/Boot#init()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                phase = SinkReachabilityWindow.PHASE_A_STARTUP_ONLY,
                roots = listOf("root-boot"),
            )
        val unhitSteadySite =
            appSite(
                id = "site-unhit-steady",
                caller = "com/acme/Backup#send()V",
                callee = "java/net/Socket#connect(Ljava/net/SocketAddress;I)V",
                effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                hint = StaticHoleArgument.StaticLiteral("backup.internal:8443"),
            )
        val unhitStartupSite =
            appSite(
                id = "site-unhit-startup",
                caller = "com/acme/Boot#unused()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                phase = SinkReachabilityWindow.PHASE_A_STARTUP_ONLY,
            )
        val manifest =
            manifestOf(
                sites = listOf(statSite, startupObsSite, unhitSteadySite, unhitStartupSite),
                roots =
                    listOf(
                        root("root-stat", "com/acme/Probe#exists()Z", AttributionRootKind.WEB_ENDPOINT, "site-stat"),
                        root("root-boot", "com/acme/Boot#init()V", AttributionRootKind.STARTUP_ENTRYPOINT, "site-startup-obs"),
                    ),
            )
        val observations =
            listOf(
                openObservation(listOf("/etc/hostname"), "com.acme.Probe", "exists", "java.nio.file.Files", "exists"),
                openObservation(listOf("/etc/app.props"), "com.acme.Boot", "init", "java.nio.file.Files", "readString"),
                openObservation(listOf("/tmp/evil"), "com.acme.RogueGadget", "run", "java.nio.file.Files", "readString"),
            )

        val report = SinkSiteReconciler.reconcile(manifest, observations)
        assertEquals(1, report.outOfModelEscapes.size)
        assertFalse(report.policyEligibility)
        assertFalse(report.governing)

        val byId = report.enforcementAdvice.associateBy { it.siteId }
        assertEquals(EnforcementTargetRecommendation.TIER1_LANDLOCK_ONLY, checkNotNull(byId["site-stat"]).target)
        assertEquals(EnforcementTargetRecommendation.TIER1_LANDLOCK_ONLY, checkNotNull(byId["site-startup-obs"]).target)
        assertEquals(EnforcementTargetRecommendation.UNEXERCISED_STEADY_STATE, checkNotNull(byId["site-unhit-steady"]).target)
        assertEquals("backup.internal:8443", checkNotNull(byId["site-unhit-steady"]).staticLiteralHint)
        assertEquals(EnforcementTargetRecommendation.STARTUP_ONLY_UNEXERCISED, checkNotNull(byId["site-unhit-startup"]).target)
        assertTrue(
            report.enforcementAdvice.all { EnforcementPrecondition.RESOLVE_OUT_OF_MODEL_ESCAPES_FIRST in it.preconditions },
        )

        val text = report.toText()
        assertTrue(text.contains("Enforcement-Target Advice (Advisory Only, policy_eligibility=false)"))
        assertTrue(text.contains("UNEXERCISED_STEADY_STATE"))
        assertTrue(text.contains("RESOLVE_OUT_OF_MODEL_ESCAPES_FIRST"))
        assertTrue(text.contains("literal=backup.internal:8443"))

        val jsonObj = Json.parseToJsonElement(report.toJson()).jsonObject
        val adviceArr = checkNotNull(jsonObj["enforcementAdvice"]).jsonArray
        assertEquals(4, adviceArr.size)
        val unhitJson = adviceArr.map { it.jsonObject }.single { it["siteId"]?.jsonPrimitive?.content == "site-unhit-steady" }
        assertEquals("backup.internal:8443", unhitJson["staticLiteralHint"]?.jsonPrimitive?.content)
        assertEquals("UNEXERCISED_STEADY_STATE", unhitJson["target"]?.jsonPrimitive?.content)
    }

    private fun appSite(
        id: String,
        caller: String,
        callee: String,
        effects: List<JvmEffect>,
        originKind: SinkOriginKind = SinkOriginKind.JDK_CATALOG,
        phase: SinkReachabilityWindow = SinkReachabilityWindow.PHASE_B_SCOPED,
        roots: List<String> = emptyList(),
        hint: StaticHoleArgument = StaticHoleArgument.Unresolved,
    ): SinkSite =
        SinkSite(
            id = id,
            tier = SinkSiteTier.APPLICATION,
            callerMethod = caller,
            sinkCallee = callee,
            bytecodeIndex = 4,
            originKind = originKind,
            originLabel = "test",
            phase = phase,
            effects = effects,
            reachableFromRoots = roots,
            witnessChain = listOf(caller, callee),
            argumentHint = hint,
        )

    private fun root(
        id: String,
        method: String,
        kind: AttributionRootKind,
        siteId: String,
    ): AttributionRoot =
        AttributionRoot(
            id = id,
            method = method,
            kind = kind,
            reachableSinkSiteIds = listOf(siteId),
        )

    private fun manifestOf(
        sites: List<SinkSite>,
        roots: List<AttributionRoot>,
    ): SinkSiteManifest =
        SinkSiteManifest(
            jarName = "advisor-test.jar",
            profileName = "advisor-test",
            canonicalContentSha256 = "0".repeat(64),
            sinkSites = sites,
            attributionRoots = roots,
        )

    private fun openObservation(
        resources: List<String>,
        callerClass: String,
        callerMethod: String,
        sinkClass: String,
        sinkMethod: String,
    ): RuntimeObservation =
        RuntimeObservation(
            syscall = "openat",
            effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
            resources = resources,
            stackTrace =
                listOf(
                    RuntimeStackFrame(sinkClass, sinkMethod),
                    RuntimeStackFrame(callerClass, callerMethod),
                ),
        )

    @Test
    fun `routes static AI_TOOL reachable io_uring and AsynchronousFileChannel sites to PORTAL_ISOLATION_REQUIRED`() {
        val sharedAiSite =
            appSite(
                id = "site-shared-ai",
                caller = "com/acme/SharedReader#read()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                roots = listOf("root-web", "root-ai"),
            )
        val ioUringSite =
            appSite(
                id = "site-uring",
                caller = "com/acme/RingIo#submit()V",
                callee = "io/netty/channel/uring/Native#ioUringSetup()I",
                effects = listOf(JvmEffect.JVM_EFFECT_IO_URING),
                roots = listOf("root-web-uring"),
            )
        val asyncChanSite =
            appSite(
                id = "site-async-chan",
                caller = "com/acme/AsyncFile#open()V",
                callee = "java/nio/channels/AsynchronousFileChannel#open(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/AsynchronousFileChannel;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                roots = listOf("root-web-chan"),
            )
        val manifest =
            manifestOf(
                sites = listOf(sharedAiSite, ioUringSite, asyncChanSite),
                roots =
                    listOf(
                        root("root-web", "com/acme/SharedReader#read()V", AttributionRootKind.WEB_ENDPOINT, "site-shared-ai"),
                        root("root-ai", "com/acme/AiEntry#invoke()V", AttributionRootKind.AI_TOOL, "site-shared-ai"),
                        root("root-web-uring", "com/acme/RingIo#submit()V", AttributionRootKind.WEB_ENDPOINT, "site-uring"),
                        root("root-web-chan", "com/acme/AsyncFile#open()V", AttributionRootKind.WEB_ENDPOINT, "site-async-chan"),
                    ),
            )
        val observations =
            listOf(
                openObservation(listOf("/etc/shared.conf"), "com.acme.SharedReader", "read", "java.nio.file.Files", "readString"),
                RuntimeObservation(
                    syscall = "io_uring_setup",
                    effects = setOf(JvmEffect.JVM_EFFECT_IO_URING),
                    resources = emptyList(),
                    stackTrace = listOf(RuntimeStackFrame("com.acme.RingIo", "submit")),
                ),
                openObservation(
                    listOf("/etc/async.dat"),
                    "com.acme.AsyncFile",
                    "open",
                    "java.nio.channels.AsynchronousFileChannel",
                    "open",
                ),
            )

        val byId = SinkSiteReconciler.reconcile(manifest, observations).enforcementAdvice.associateBy { it.siteId }
        for (id in listOf("site-shared-ai", "site-uring", "site-async-chan")) {
            assertEquals(EnforcementTargetRecommendation.PORTAL_ISOLATION_REQUIRED, checkNotNull(byId[id]).target, "Expected portal for $id")
        }
    }

    @Test
    fun `rejects JDK_METHOD_HANDLE and clinit from MODE_B_LIVE_CANDIDATE and checks AI_TOOL before PHASE_A_STARTUP_ONLY`() {
        val mhSite =
            appSite(
                id = "site-mh",
                caller = "com/acme/MhReader#read()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                originKind = SinkOriginKind.JDK_METHOD_HANDLE,
                roots = listOf("root-mh"),
            )
        val clinitSite =
            appSite(
                id = "site-clinit",
                caller = "com/acme/StaticReader#<clinit>()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                roots = listOf("root-clinit"),
            )
        val startupAiSite =
            appSite(
                id = "site-startup-ai",
                caller = "com/acme/BootAi#init()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                phase = SinkReachabilityWindow.PHASE_A_STARTUP_ONLY,
                roots = listOf("root-ai-startup"),
            )
        val manifest =
            manifestOf(
                sites = listOf(mhSite, clinitSite, startupAiSite),
                roots =
                    listOf(
                        root("root-mh", "com/acme/MhReader#read()V", AttributionRootKind.WEB_ENDPOINT, "site-mh"),
                        root("root-clinit", "com/acme/StaticReader#<clinit>()V", AttributionRootKind.WEB_ENDPOINT, "site-clinit"),
                        root("root-ai-startup", "com/acme/BootAi#init()V", AttributionRootKind.AI_TOOL, "site-startup-ai"),
                    ),
            )
        val observations =
            listOf(
                openObservation(listOf("/etc/mh.conf"), "com.acme.MhReader", "read", "java.nio.file.Files", "readString"),
                openObservation(listOf("/etc/clinit.conf"), "com.acme.StaticReader", "<clinit>", "java.nio.file.Files", "readString"),
                openObservation(listOf("/etc/ai.conf"), "com.acme.BootAi", "init", "java.nio.file.Files", "readString"),
            )

        val byId = SinkSiteReconciler.reconcile(manifest, observations).enforcementAdvice.associateBy { it.siteId }
        assertEquals(EnforcementTargetRecommendation.TIER1_LANDLOCK_ONLY, checkNotNull(byId["site-mh"]).target)
        assertEquals(EnforcementTargetRecommendation.TIER1_LANDLOCK_ONLY, checkNotNull(byId["site-clinit"]).target)
        assertEquals(EnforcementTargetRecommendation.PORTAL_ISOLATION_REQUIRED, checkNotNull(byId["site-startup-ai"]).target)
    }

    @Test
    fun `sanitizes ANSI and newline control characters in advice text output`() {
        val site =
            appSite(
                id = "site-ctrl",
                caller = "com/acme/Ctrl#read()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                roots = listOf("root-ctrl"),
                hint = StaticHoleArgument.StaticLiteral("/etc/app\u001b[31m\r\nSPOOFED"),
            )
        val manifest =
            manifestOf(
                sites = listOf(site),
                roots = listOf(root("root-ctrl", "com/acme/Ctrl#read()V", AttributionRootKind.WEB_ENDPOINT, "site-ctrl")),
            )
        val obs =
            openObservation(
                listOf("/tmp/evil\u001b]0;title\u0007\nMODE_B_LIVE_CANDIDATE"),
                "com.acme.Ctrl",
                "read",
                "java.nio.file.Files",
                "readString",
            )
        val text = SinkSiteReconciler.reconcile(manifest, listOf(obs)).toText()
        assertFalse(text.contains('\u001b'))
        assertFalse(text.contains("\nSPOOFED"))
        assertFalse(text.contains("\nMODE_B_LIVE_CANDIDATE"))
    }

    @Test
    fun `routes pure-Java PHASE_A_STARTUP_ONLY off-stack SharedAsyncWitness to TIER1_LANDLOCK_ONLY while keeping guards`() {
        val startupOffStack =
            appSite(
                id = "site-startup-async",
                caller = "com/acme/LiveProbeApp#readSecret()Ljava/lang/String;",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                phase = SinkReachabilityWindow.PHASE_A_STARTUP_ONLY,
                roots = listOf("root-main"),
            )
        val steadyOffStack =
            appSite(
                id = "site-steady-async",
                caller = "com/acme/Worker#read()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                roots = listOf("root-web"),
            )
        val startupAi =
            appSite(
                id = "site-startup-ai-async",
                caller = "com/acme/AiBoot#read()V",
                callee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                phase = SinkReachabilityWindow.PHASE_A_STARTUP_ONLY,
                roots = listOf("root-ai"),
            )
        val startupUring =
            appSite(
                id = "site-startup-uring-async",
                caller = "com/acme/UringBoot#init()V",
                callee = "io/netty/channel/uring/Native#ioUringSetup()I",
                effects = listOf(JvmEffect.JVM_EFFECT_IO_URING),
                phase = SinkReachabilityWindow.PHASE_A_STARTUP_ONLY,
                roots = listOf("root-main"),
            )
        val startupNative =
            appSite(
                id = "site-startup-native-async",
                caller = "com/acme/NativeBoot#open()V",
                callee = "org/sqlite/core/NativeDB#_open_utf8(Ljava/lang/String;I)V",
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                originKind = SinkOriginKind.JNI_WAIVER,
                phase = SinkReachabilityWindow.PHASE_A_STARTUP_ONLY,
                roots = listOf("root-main"),
            )
        val manifest =
            manifestOf(
                sites = listOf(startupOffStack, steadyOffStack, startupAi, startupUring, startupNative),
                roots =
                    listOf(
                        root("root-main", "com/acme/LiveProbeApp#main([Ljava/lang/String;)V", AttributionRootKind.STARTUP_ENTRYPOINT, "site-startup-async"),
                        root("root-web", "com/acme/Entry#handle()V", AttributionRootKind.WEB_ENDPOINT, "site-steady-async"),
                        root("root-ai", "com/acme/AiEntry#invoke()V", AttributionRootKind.AI_TOOL, "site-startup-ai-async"),
                    ),
            )
        val observations =
            listOf(
                openObservation(listOf("/etc/a"), "com.acme.LiveProbeApp", "readSecret", "java.nio.file.Files", "readString"),
                openObservation(listOf("/etc/b"), "com.acme.Worker", "read", "java.nio.file.Files", "readString"),
                openObservation(listOf("/etc/c"), "com.acme.AiBoot", "read", "java.nio.file.Files", "readString"),
                RuntimeObservation(
                    syscall = "io_uring_setup",
                    effects = setOf(JvmEffect.JVM_EFFECT_IO_URING),
                    resources = emptyList(),
                    stackTrace = listOf(RuntimeStackFrame("com.acme.UringBoot", "init")),
                ),
                RuntimeObservation(
                    syscall = "openat",
                    effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                    resources = listOf("/var/db.sqlite"),
                    stackTrace = listOf(RuntimeStackFrame("com.acme.NativeBoot", "open")),
                ),
            )

        val report = SinkSiteReconciler.reconcile(manifest, observations)
        assertTrue(report.observations.all { it is ReconciledObservation.SharedAsyncWitness })
        val byId = report.enforcementAdvice.associateBy { it.siteId }
        assertEquals(EnforcementTargetRecommendation.TIER1_LANDLOCK_ONLY, checkNotNull(byId["site-startup-async"]).target)
        for (id in listOf("site-steady-async", "site-startup-ai-async", "site-startup-uring-async", "site-startup-native-async")) {
            assertEquals(EnforcementTargetRecommendation.PORTAL_ISOLATION_REQUIRED, checkNotNull(byId[id]).target, "Expected portal for $id")
        }
    }
}
