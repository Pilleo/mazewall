package dev.mazewall.profiler

import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.api.IncompleteProfileException
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.api.ObservationCorrelation
import dev.mazewall.profiler.api.ObservationSource
import dev.mazewall.profiler.api.PathResolution
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfileObservation
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.compiler.BobCompiler
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class ProfileDocumentTest {
    @Test
    fun `measured complete coverage round trips with its bill of behavior`() {
        val observations = listOf(openObservation("/tmp/profile-document-test/app.conf"))
        val coverage = completeCoverage(observations)
        val result = ProfilingResult(Unit, BobCompiler.compileObservations(observations), emptyMap(), coverage)

        val document = ProfileDocument.fromJson(result.toProfileDocumentJson())

        assertEquals(1, document.formatVersion)
        assertEquals(result.behavior, document.behavior)
        assertEquals(coverage, document.coverage)
        assertTrue(document.coverage.complete)
    }

    @Test
    fun `dedicated worker policy rejects a legacy completion attestation`() {
        assertFailsWith<IncompleteProfileException> {
            ProfilingResult.dedicatedWorkerPoliciesFromDocument("""{"mazewallComplete": true, "syscalls": []}""")
        }
    }

    @Test
    fun `dedicated worker policy rejects missing plain and incomplete evidence`() {
        val incomplete =
            ProfilingResult(Unit, BillOfBehavior(syscalls = emptySet()), emptyMap(), ProfilingCoverage.absent())
                .toProfileDocumentJson()

        listOf("{}", BillOfBehavior(syscalls = emptySet()).encodeBehaviorJson(), incomplete).forEach { input ->
            assertFailsWith<IncompleteProfileException> {
                ProfilingResult.dedicatedWorkerPoliciesFromDocument(input)
            }
        }
    }

    @Test
    fun `document import checks persisted completeness facts`() {
        val complete = ProfilingResult(Unit, BillOfBehavior(), emptyMap(), completeCoverage()).toProfileDocumentJson()
        val inconsistent = listOf(
            complete.replace("\"droppedEvents\": 0", "\"droppedEvents\": 3"),
            complete.replace("\"drainComplete\": true", "\"drainComplete\": false"),
            complete.replace("\"pathResolution\": \"NONE\"", "\"pathResolution\": \"TRUNCATED\""),
            complete.replace("\"ioUring\": \"UNSEEN\"", "\"ioUring\": \"BLIND\""),
            complete.replace("\"strategy\": \"USER_NOTIF\"", "\"strategy\": \"EBPF\""),
        )
        for (document in inconsistent) {
            assertFalse(document == complete, "Fixture must change a persisted fact")
            assertFailsWith<IllegalArgumentException> { ProfileDocument.fromJson(document) }
            val incomplete = document.replace("\"complete\": true", "\"complete\": false")
            assertFalse(ProfileDocument.fromJson(incomplete).coverage.complete)
        }
    }

    @Test
    fun `complete imported behavior rejects a syscall the decoder cannot retain`() {
        val observations = listOf(
            ProfileObservation.Syscall(
                ObservationCorrelation(1, Tid(1)),
                ObservationSource.USER_NOTIF,
                "READ",
            ),
        )
        val result = ProfilingResult(Unit, BobCompiler.compileObservations(observations), emptyMap(), completeCoverage(observations))
        val document = result.toProfileDocumentJson().replace("\"READ\"", "\"UNRECOGNIZED_SYSCALL\"")
        assertFailsWith<IllegalArgumentException> { ProfileDocument.fromJson(document) }
        val incomplete = document.replace("\"complete\": true", "\"complete\": false")
        assertFalse(ProfileDocument.fromJson(incomplete).coverage.complete)
    }

    @Test
    fun `copy replacing behavior with unobserved path loses completeness and blocks policy conversion`() {
        val observations = listOf(openObservation("/tmp/profile-document-test/app.conf"))
        val measured = ProfilingResult("ok", BobCompiler.compileObservations(observations), emptyMap(), completeCoverage(observations))
        val edited = measured.behavior.copy(opens = measured.behavior.opens + "/etc/shadow")

        val copied = measured.copy(behavior = edited)

        assertFalse(copied.coverage.complete)
        assertTrue(copied.coverage.warnings.any { "does not match" in it })
        assertFailsWith<IncompleteProfileException> { copied.toPolicy() }
        assertFailsWith<IncompleteProfileException> { copied.toDsl() }
        assertFailsWith<IncompleteProfileException> { copied.toDedicatedWorkerPolicies() }
    }

    @Test
    fun `value-only copy retains measured completeness`() {
        val observations = listOf(openObservation("/tmp/profile-document-test/app.conf"))
        val measured = ProfilingResult("initial", BobCompiler.compileObservations(observations), emptyMap(), completeCoverage(observations))

        val transformed = measured.copy(value = "mapped")

        assertTrue(transformed.coverage.complete)
        assertNotNull(transformed.toPolicy())
        assertTrue(transformed.toDsl().contains("/tmp/profile-document-test/app.conf"))
    }

    @Test
    fun `constructor direct conversion and merged behavior cannot reuse complete coverage for different paths`() {
        val obsA = listOf(openObservation("/tmp/profile-document-test/a.conf"))
        val obsB = listOf(openObservation("/tmp/profile-document-test/b.conf"))
        val resultA = ProfilingResult(Unit, BobCompiler.compileObservations(obsA), emptyMap(), completeCoverage(obsA))
        val behaviorB = BobCompiler.compileObservations(obsB)
        val edited = resultA.behavior.copy(opens = resultA.behavior.opens + "/etc/shadow")
        val merged = resultA.behavior + behaviorB

        val rebound = ProfilingResult(Unit, edited, emptyMap(), resultA.coverage)
        assertFalse(rebound.coverage.complete)
        assertFailsWith<IncompleteProfileException> { rebound.toPolicy() }
        assertFailsWith<IncompleteProfileException> { edited.toPolicy(coverage = resultA.coverage) }
        assertFailsWith<IncompleteProfileException> { edited.toDsl(coverage = resultA.coverage) }
        assertFailsWith<IncompleteProfileException> { merged.toPolicy(coverage = resultA.coverage) }
        assertFailsWith<IncompleteProfileException> { merged.toDsl(coverage = resultA.coverage) }
    }

    @Test
    fun `imported ProfileDocument preserves completeness for unmodified behavior and rejects rebound edits`() {
        val observations = listOf(openObservation("/tmp/profile-document-test/app.conf"))
        val result = ProfilingResult(Unit, BobCompiler.compileObservations(observations), emptyMap(), completeCoverage(observations))
        val document = ProfileDocument.fromJson(result.toProfileDocumentJson())

        assertTrue(document.coverage.complete)
        assertNotNull(document.behavior.toPolicy(coverage = document.coverage))

        val edited = document.behavior.copy(opens = document.behavior.opens + "/etc/shadow")
        assertFailsWith<IncompleteProfileException> { edited.toPolicy(coverage = document.coverage) }
        assertFailsWith<IncompleteProfileException> { ProfilingResult(Unit, edited, emptyMap(), document.coverage).toPolicy() }
    }

    @Test
    fun `connectEndpoint in stackProfile round trips through ProfileDocument JSON`() {
        val connectEvent =
            TraceEvent
                .Generic(
                tid = Tid(7),
                syscallName = "CONNECT",
                args = listOf(3L, 0L, 16L),
            ).also {
                it.attachConnectEvidence(ConnectResolution.Resolved(NetworkEndpoint("127.0.0.1", 5432)))
            }
        val frame = StackTraceElement("com.acme.DbClient", "connect", "DbClient.java", 42)
        val behavior =
            BillOfBehavior(
                syscalls = setOf(Syscall.CONNECT),
                connects = setOf(NetworkEndpoint("127.0.0.1", 5432)),
                stackProfile = mapOf(connectEvent to listOf(arrayOf(frame))),
            )
        val json = ProfilingResult(Unit, behavior, behavior.stackProfile, ProfilingCoverage.absent()).toProfileDocumentJson()
        assertTrue(json.contains("\"connectEndpoint\": \"127.0.0.1:5432\""), "Expected connectEndpoint in JSON: $json")

        val decoded = ProfileDocument.fromJson(json)
        val entry = decoded.behavior.stackProfile.keys
            .single()
        val resolved = entry.connectResolution as? ConnectResolution.Resolved
        assertNotNull(resolved)
        assertEquals(NetworkEndpoint("127.0.0.1", 5432), resolved.endpoint)
    }

    @Test
    fun `fromJson rejects unknown ebpf kind and path failure reason with IllegalArgumentException and accepts explicit JsonNull`() {
        val baseJson = ProfilingResult(Unit, BillOfBehavior(), emptyMap(), completeCoverage()).toProfileDocumentJson()
        val unknownEbpf = baseJson.replace("\"DENIED\"", "\"FUTURE_KIND\"")
        assertFailsWith<IllegalArgumentException> { ProfileDocument.fromJson(unknownEbpf) }
        assertFailsWith<IncompleteProfileException> { ProfilingResult.dedicatedWorkerPoliciesFromDocument(unknownEbpf) }
        assertFailsWith<IncompleteProfileException> { ProfilingResult.dedicatedWorkerPoliciesFromDocument("{bad json") }

        val withNullEnvAndCause =
            baseJson
                .replace("\"complete\": true", "\"complete\": false")
                .replace(
                    "\"kernelRelease\": \"test\",",
                    "\"kernelRelease\": \"test\",\n    \"landlockAbi\": null,\n    \"ioUringDisabled\": null,",
                ).replace(
                    "\"pathFailures\": []",
                    "\"pathFailures\": [{\"operandIndex\": 0, \"reason\": \"Missing\", \"detail\": \"gone\", \"cause\": {\"type\": \"IOException\", \"message\": null}}]",
                )
        val decoded = ProfileDocument.fromJson(withNullEnvAndCause)
        assertEquals(null, decoded.coverage.environment.landlockAbi)
        assertEquals(null, decoded.coverage.environment.ioUringDisabled)
        assertEquals(
            null,
            decoded.coverage.pathFailures
            .single()
            .cause
            ?.message,
        )

        val unknownReason = withNullEnvAndCause.replace("\"Missing\"", "\"FutureReason\"")
        assertFailsWith<IllegalArgumentException> { ProfileDocument.fromJson(unknownReason) }
    }

    @Test
    fun `ProfileDocument round trips non-session SUBPROCESS_USER_NOTIF and STRACE collector kinds`() {
        val subprocessCoverage =
            ProfilingCoverage.inferSubprocess(
                strategyReason = "subprocess user_notif test",
                observations = emptyList(),
                droppedEvents = 0,
                drainComplete = true,
                environment = ProfileEnvironment("test", EbpfLoad.Denied("not enabled")),
            )
        val subprocessJson = ProfilingResult(Unit, BillOfBehavior(), emptyMap(), subprocessCoverage).toProfileDocumentJson()
        assertTrue(subprocessJson.contains("\"strategy\": \"SUBPROCESS_USER_NOTIF\""))
        val decodedSubprocess = ProfileDocument.fromJson(subprocessJson)
        assertEquals(dev.mazewall.profiler.api.ProfileCollectorKind.SUBPROCESS_USER_NOTIF, decodedSubprocess.coverage.collectorKind)
        assertEquals(null, decodedSubprocess.coverage.strategy)
        assertTrue(decodedSubprocess.coverage.complete)

        val straceCoverage =
            ProfilingCoverage.infer(
                collectorKind = dev.mazewall.profiler.api.ProfileCollectorKind.STRACE,
                strategyReason = "strace tooling test",
                processWide = true,
                observations = emptyList(),
                stacks = StackAttribution.SKIPPED,
                droppedEvents = 0,
                drainComplete = true,
                environment = ProfileEnvironment("test", EbpfLoad.Denied("not enabled")),
            )
        val straceJson = ProfilingResult(Unit, BillOfBehavior(), emptyMap(), straceCoverage).toProfileDocumentJson()
        assertTrue(straceJson.contains("\"strategy\": \"STRACE\""))
        val decodedStrace = ProfileDocument.fromJson(straceJson)
        assertEquals(dev.mazewall.profiler.api.ProfileCollectorKind.STRACE, decodedStrace.coverage.collectorKind)
        assertEquals(null, decodedStrace.coverage.strategy)
        assertTrue(decodedStrace.coverage.complete)
    }

    private fun openObservation(path: String): ProfileObservation =
        ProfileObservation.Syscall(
            correlation = ObservationCorrelation(1, Tid(1)),
            source = ObservationSource.USER_NOTIF,
            name = "OPENAT",
            paths = listOf(path),
            openFlags = 0L,
        )

    private fun completeCoverage(observations: List<ProfileObservation> = emptyList()): ProfilingCoverage =
        ProfilingCoverage.infer(
            strategy = ProfileStrategy.USER_NOTIF,
            strategyReason = "test measurement",
            processWide = true,
            observations = observations,
            stacks = StackAttribution.SKIPPED,
            droppedEvents = 0,
            drainComplete = true,
            environment = ProfileEnvironment("test", EbpfLoad.Denied("not enabled")),
        )
}
