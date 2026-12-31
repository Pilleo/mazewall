package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.internal.RtaCallGraphEngine.EscapeFinding
import dev.mazewall.sbob.core.internal.RtaCallGraphEngine.EscapeType
import dev.mazewall.sbob.core.internal.RtaCallGraphEngine.RtaCallGraphView
import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.time.LocalDate

class UnsoundnessGuardPitestTest {
    private val refDate = LocalDate.of(2026, 6, 1)
    private val appCaller = MethodSignature("com/example/App", "run", "()V")
    private val appRoot = MethodSignature("com/example/App", "main", "([Ljava/lang/String;)V")
    private val libCaller = MethodSignature("org/lib/Loader", "load", "()V")
    private val nativeMethod = MethodSignature("org/ext/Native", "call", "()I")

    @Test
    fun `unmodeled native and unsafe jackson typing always fail closed with witness path`() {
        val cg = callGraph(witnesses = mapOf(appCaller to appRoot))
        val nativeEx = assertThrows<SbobFailureException> {
            verify(
                findings = listOf(EscapeFinding(EscapeType.UNMODELED_NATIVE, appCaller, "native escape")),
                callGraph = cg,
            )
        }
        assertEquals(ExitCode.ERR_UNMODELED_NATIVE_METHOD, nativeEx.exitCode)
        assertTrue(nativeEx.message.orEmpty().contains("native escape"))
        assertEquals(listOf(appRoot.toString(), appCaller.toString()), nativeEx.witnessChain)

        val jacksonEx = assertThrows<SbobFailureException> {
            verify(
                findings = listOf(EscapeFinding(EscapeType.UNSAFE_JACKSON_TYPING, appCaller, "jackson escape")),
                callGraph = cg,
            )
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, jacksonEx.exitCode)
        assertEquals(listOf(appRoot.toString(), appCaller.toString()), jacksonEx.witnessChain)
    }

    @Test
    fun `defineClass and evalOrJndi fail for app or strict mode and bound in library mode`() {
        for (type in listOf(EscapeType.DYNAMIC_DEFINE_CLASS, EscapeType.DYNAMIC_EVAL_OR_JNDI)) {
            val appEx = assertThrows<SbobFailureException> {
                verify(findings = listOf(EscapeFinding(type, appCaller, "app $type", isApplicationCode = true)))
            }
            assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, appEx.exitCode)

            val strictEx = assertThrows<SbobFailureException> {
                verify(
                    findings = listOf(EscapeFinding(type, libCaller, "lib $type", isApplicationCode = false)),
                    strictLibraryClassLoading = true,
                )
            }
            assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, strictEx.exitCode)

            val libAudit = verify(
                findings = listOf(EscapeFinding(type, libCaller, "lib $type", isApplicationCode = false)),
                strictLibraryClassLoading = false,
            )
            assertEquals(listOf("${type.name}:$libCaller"), libAudit.boundedLibraryEscapes)
        }
    }

    @Test
    fun `ffi downcall requires matching FFI_DOWNCALL waiver and sorts applied waivers`() {
        val unwaived = assertThrows<SbobFailureException> {
            verify(findings = listOf(EscapeFinding(EscapeType.FFI_DOWNCALL, appCaller, "ffi")))
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, unwaived.exitCode)

        val wB = waiver("w-b", appCaller.toString(), EscapeKind.FFI_DOWNCALL, "2026-12-31")
        val wA = waiver("w-a", libCaller.toString(), EscapeKind.FFI_DOWNCALL, "2026-12-31")
        val audit = verify(
            findings = listOf(
                EscapeFinding(EscapeType.FFI_DOWNCALL, appCaller, "ffi1"),
                EscapeFinding(EscapeType.FFI_DOWNCALL, libCaller, "ffi2"),
            ),
            waivers = SbobWaivers(waivers = listOf(wB, wA)),
        )
        assertEquals(listOf("w-a", "w-b"), audit.appliedWaivers.map { it.id })
        assertEquals("2026-06-01", audit.effectiveReferenceDateUtc)
        assertEquals(wA.auditDigest(), audit.appliedWaivers[0].sha256)
        assertEquals("2026-12-31", audit.appliedWaivers[0].expiresOnUtc)
    }

    @Test
    fun `method handle lookup handles app, strict, jdk sink target, library waiver, and bounded escape`() {
        // App without waiver fails
        val appEx = assertThrows<SbobFailureException> {
            verify(findings = listOf(EscapeFinding(EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP, appCaller, "mh", isApplicationCode = true)))
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, appEx.exitCode)

        // Library targeting JDK sink fails without waiver
        val sinkEx = assertThrows<SbobFailureException> {
            verify(
                findings = listOf(
                    EscapeFinding(EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP, libCaller, "mh-sink", isApplicationCode = false, targetsJdkSinkClass = true),
                ),
            )
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, sinkEx.exitCode)

        // Strict library fails without waiver
        val strictEx = assertThrows<SbobFailureException> {
            verify(
                findings = listOf(EscapeFinding(EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP, libCaller, "mh-strict", isApplicationCode = false)),
                strictLibraryClassLoading = true,
            )
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, strictEx.exitCode)

        // Library with waiver records applied waiver (no bounded escape)
        val w = waiver("mh-waiver", libCaller.toString(), EscapeKind.DYNAMIC_CLASS_FOR_NAME, "2026-12-31")
        val waivedAudit = verify(
            findings = listOf(EscapeFinding(EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP, libCaller, "mh-lib", isApplicationCode = false)),
            waivers = SbobWaivers(waivers = listOf(w)),
        )
        assertEquals(listOf("mh-waiver"), waivedAudit.appliedWaivers.map { it.id })
        assertTrue(waivedAudit.boundedLibraryEscapes.isEmpty())

        // Library without waiver records bounded escape
        val boundedAudit = verify(
            findings = listOf(EscapeFinding(EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP, libCaller, "mh-lib", isApplicationCode = false)),
        )
        assertEquals(listOf("DYNAMIC_METHOD_HANDLE_LOOKUP:$libCaller"), boundedAudit.boundedLibraryEscapes)
    }

    @Test
    fun `class forName enforces @SbobReflectiveCaller, conditional reachability, jdk sink denial, waivers, and bounded escapes`() {
        val targetClass = "com/example/Plugin"
        val triggerClass = "com/example/Trigger"
        val conditionalMeta = ReachabilityMetadataParser.ParsedMetadata.EMPTY.copy(
            conditionalReflectionByTrigger = mapOf(triggerClass to setOf(targetClass)),
        )

        // App with @SbobReflectiveCaller satisfied by conditional metadata trigger passes
        val okAudit = verify(
            findings = listOf(EscapeFinding(EscapeType.DYNAMIC_CLASS_FOR_NAME, appCaller, "cfn", isApplicationCode = true)),
            appGraph = appGraph(mapOf(appCaller to listOf(targetClass))),
            reachability = conditionalMeta,
            callGraph = callGraph(reachableClasses = setOf(triggerClass)),
        )
        assertTrue(okAudit.appliedWaivers.isEmpty())
        assertTrue(okAudit.boundedLibraryEscapes.isEmpty())

        // App with @SbobReflectiveCaller targeting missing reachability metadata fails
        val missingEx = assertThrows<SbobFailureException> {
            verify(
                findings = listOf(EscapeFinding(EscapeType.DYNAMIC_CLASS_FOR_NAME, appCaller, "cfn", isApplicationCode = true)),
                appGraph = appGraph(mapOf(appCaller to listOf(targetClass))),
                reachability = conditionalMeta,
                callGraph = callGraph(reachableClasses = emptySet()),
            )
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, missingEx.exitCode)
        assertTrue(missingEx.message.orEmpty().contains("missing reachability-metadata.json"))

        // App with @SbobReflectiveCaller empty list fails
        val emptyEx = assertThrows<SbobFailureException> {
            verify(
                findings = listOf(EscapeFinding(EscapeType.DYNAMIC_CLASS_FOR_NAME, appCaller, "cfn", isApplicationCode = true)),
                appGraph = appGraph(mapOf(appCaller to emptyList())),
            )
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, emptyEx.exitCode)

        // App with @SbobReflectiveCaller targeting JDK sink fails
        val jdkSink = SinkCatalog.knownSinkOwners.first()
        val sinkEx = assertThrows<SbobFailureException> {
            verify(
                findings = listOf(EscapeFinding(EscapeType.DYNAMIC_CLASS_FOR_NAME, appCaller, "cfn", isApplicationCode = true)),
                appGraph = appGraph(mapOf(appCaller to listOf(jdkSink))),
                reachability = ReachabilityMetadataParser.ParsedMetadata.EMPTY.copy(allRegisteredReflectionTargets = setOf(jdkSink)),
            )
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, sinkEx.exitCode)
        assertTrue(sinkEx.message.orEmpty().contains("cannot authorize JDK sink classes"))

        // Library with valid @SbobReflectiveCaller + metadata skips bounded escape
        val libAnnotated = verify(
            findings = listOf(EscapeFinding(EscapeType.DYNAMIC_CLASS_FOR_NAME, libCaller, "cfn-lib", isApplicationCode = false)),
            appGraph = appGraph(mapOf(libCaller to listOf(targetClass))),
            reachability = ReachabilityMetadataParser.ParsedMetadata.EMPTY.copy(allRegisteredReflectionTargets = setOf(targetClass)),
        )
        assertTrue(libAnnotated.boundedLibraryEscapes.isEmpty())

        // Library with matching waiver applies waiver
        val w = waiver("cfn-waiver", libCaller.toString(), EscapeKind.DYNAMIC_CLASS_FOR_NAME, "2026-12-31")
        val libWaived = verify(
            findings = listOf(EscapeFinding(EscapeType.DYNAMIC_CLASS_FOR_NAME, libCaller, "cfn-lib", isApplicationCode = false)),
            waivers = SbobWaivers(waivers = listOf(w)),
        )
        assertEquals(listOf("cfn-waiver"), libWaived.appliedWaivers.map { it.id })
        assertTrue(libWaived.boundedLibraryEscapes.isEmpty())

        // Library without waiver or annotation records bounded escape
        val libBounded = verify(
            findings = listOf(EscapeFinding(EscapeType.DYNAMIC_CLASS_FOR_NAME, libCaller, "cfn-lib", isApplicationCode = false)),
        )
        assertEquals(listOf("DYNAMIC_CLASS_FOR_NAME:$libCaller"), libBounded.boundedLibraryEscapes)

        // Library with JDK sink annotated falls through to bounded escape (not silent pass)
        val libSinkBounded = verify(
            findings = listOf(EscapeFinding(EscapeType.DYNAMIC_CLASS_FOR_NAME, libCaller, "cfn-lib", isApplicationCode = false)),
            appGraph = appGraph(mapOf(libCaller to listOf(jdkSink))),
            reachability = ReachabilityMetadataParser.ParsedMetadata.EMPTY.copy(allRegisteredReflectionTargets = setOf(jdkSink)),
        )
        assertEquals(listOf("DYNAMIC_CLASS_FOR_NAME:$libCaller"), libSinkBounded.boundedLibraryEscapes)
    }

    @Test
    fun `expired waivers fail immediately and effectiveReferenceDateUtc handles null explicit date`() {
        val expired = waiver("old-w", appCaller.toString(), EscapeKind.FFI_DOWNCALL, "2026-05-31")
        val ex = assertThrows<SbobFailureException> {
            verify(
                findings = emptyList(),
                waivers = SbobWaivers(waivers = listOf(expired)),
                explicitReferenceDate = refDate,
            )
        }
        assertEquals(ExitCode.ERR_EXPIRED_WAIVER, ex.exitCode)
        assertTrue(ex.message.orEmpty().contains("old-w"))
        assertTrue(ex.message.orEmpty().contains("2026-05-31"))

        val noDateAudit = verify(findings = emptyList(), explicitReferenceDate = null)
        assertNull(noDateAudit.effectiveReferenceDateUtc)

        val explicitAudit = verify(findings = emptyList(), explicitReferenceDate = refDate)
        assertEquals("2026-06-01", explicitAudit.effectiveReferenceDateUtc)
    }

    @Test
    fun `recordUsedJniWaivers records wildcard and exact reached waivers and ignores unused`() {
        val wildcardWaiver = SbobWaivers.WaiverEntry(
            id = "jni-wild",
            caller = "org/ext/**",
            escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
            justification = "test",
            expiresOnUtc = "2026-12-31",
        )
        val exactWaiver = SbobWaivers.WaiverEntry(
            id = "jni-exact",
            caller = appCaller.toString(),
            escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
            justification = "test",
            expiresOnUtc = "2026-12-31",
        )
        val unusedWaiver = SbobWaivers.WaiverEntry(
            id = "jni-unused",
            caller = "org/other/Class.foo()V",
            escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
            justification = "test",
            expiresOnUtc = "2026-12-31",
        )
        val audit = verify(
            findings = emptyList(),
            callGraph = callGraph(
                nativeMethods = setOf(nativeMethod),
                phaseAMethods = setOf(appCaller),
            ),
            waivers = SbobWaivers(waivers = listOf(wildcardWaiver, exactWaiver, unusedWaiver)),
        )
        assertEquals(listOf("jni-exact", "jni-wild"), audit.appliedWaivers.map { it.id })
        assertTrue(
            audit.appliedWaivers
                .first { it.id == "jni-exact" }
                .coveredMethods
                .isEmpty(),
        )
        assertEquals(listOf(nativeMethod.toString()), audit.appliedWaivers.first { it.id == "jni-wild" }.coveredMethods)
    }

    private fun verify(
        findings: List<EscapeFinding>,
        appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph = appGraph(),
        reachability: ReachabilityMetadataParser.ParsedMetadata = ReachabilityMetadataParser.ParsedMetadata.EMPTY,
        callGraph: RtaCallGraphView = callGraph(),
        waivers: SbobWaivers = SbobWaivers(),
        explicitReferenceDate: LocalDate? = refDate,
        strictLibraryClassLoading: Boolean = false,
    ): UnsoundnessGuard.VerifiedAudit =
        UnsoundnessGuard.verify(
            findings = findings,
            appGraph = appGraph,
            reachability = reachability,
            callGraph = callGraph,
            waivers = waivers,
            explicitReferenceDate = explicitReferenceDate,
            strictLibraryClassLoading = strictLibraryClassLoading,
        )

    private fun appGraph(reflectiveBindings: Map<MethodSignature, List<String>> = emptyMap()) =
        UniversalEntrypointExtractor.ExtractedApplicationGraph(
        entryClassInternal = "com/example/App",
        launcherMainClass = null,
        phaseARootClasses = emptySet(),
        phaseAInstantiatedClasses = emptySet(),
        explicitSteadyStateRootMethods = null,
        universalScopedMethods = emptySet(),
        reflectiveCallerBindings = reflectiveBindings,
        scopedCandidates = emptyList(),
        httpEndpoints = emptyList(),
        serviceProviderClasses = emptySet(),
        scheduledMethods = emptySet(),
        additionalEffects = emptySet(),
        synthesizedAnnotationInterfaces = emptySet(),
        isolatedBuildToolClassPrefixes = emptySet(),
        exemptReflectiveBootstrapOwners = emptySet(),
        reflectiveLookupWrappers = emptyList(),
        syntheticGlueClasses = emptySet(),
    )

    private fun callGraph(
        reachableClasses: Set<String> = emptySet(),
        phaseAMethods: Set<MethodSignature> = emptySet(),
        nativeMethods: Set<MethodSignature> = emptySet(),
        witnesses: Map<MethodSignature, MethodSignature?> = emptyMap(),
    ) = RtaCallGraphView(
        reachableClasses = reachableClasses,
        phaseAMethods = phaseAMethods,
        phaseBMethods = emptySet(),
        callEdges = emptyMap(),
        instantiatedTypes = emptySet(),
        dynamicProxyTuples = emptySet(),
        lambdaHostClasses = emptySet(),
        phase0PreInitClasses = emptySet(),
        methodEffectsMap = emptyMap(),
        witnessParents = witnesses,
        nativeMethods = nativeMethods,
    )

    private fun waiver(
        id: String,
        caller: String,
        kind: EscapeKind,
        expiresOnUtc: String,
    ) = SbobWaivers.WaiverEntry(
        id = id,
        caller = caller,
        escapeKind = kind,
        justification = "unit test",
        expiresOnUtc = expiresOnUtc,
    )
}
