package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class ResilienceCoverageReconcilerTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `report rejects policyEligibility true in init and json decode`() {
        assertThrows(IllegalArgumentException::class.java) {
            ResilienceCoverageReport(
                policyEligibility = true,
                jarName = "app.jar",
                profileName = "app",
                canonicalContentSha256 = "0".repeat(64),
                eventFileCount = 0,
                threadLeakSummary = ThreadLeakSummary(ThreadCheckStatus.UNRECORDED, ThreadCheckStatus.UNRECORDED),
            )
        }
        val valid =
            ResilienceCoverageReport(
                jarName = "app.jar",
                profileName = "app",
                canonicalContentSha256 = "a".repeat(64),
                eventFileCount = 0,
                threadLeakSummary = ThreadLeakSummary(ThreadCheckStatus.UNRECORDED, ThreadCheckStatus.UNRECORDED),
            )
        assertFalse(valid.policyEligibility)
        val json = valid.toJson()
        assertEquals(valid, ResilienceCoverageReport.fromJson(json))
        assertThrows(IllegalArgumentException::class.java) {
            ResilienceCoverageReport.fromJson(json.replace("\"policyEligibility\": false", "\"policyEligibility\": true"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ResilienceCoverageReport.fromJson(json.replace("\"jarName\":", "\"extraKey\": 1,\n    \"jarName\":"))
        }
    }

    @Test
    fun `empty eventFiles marks all domains UNRECORDED and never clean`() {
        val inventory = sampleInventory()
        val report = ResilienceCoverageReconciler.reconcile(inventory, emptyList())

        assertFalse(report.policyEligibility)
        assertEquals(0, report.eventFileCount)
        assertFalse(report.truncated)
        assertTrue(report.resources.all { it.state == ResourceCoverageState.UNRECORDED })
        assertTrue(report.transactions.all { it.state == TransactionCoverageState.UNRECORDED })
        assertTrue(report.concurrency.all { it.state == ConcurrencyCoverageState.UNRECORDED })
        assertEquals(ThreadCheckStatus.UNRECORDED, report.threadLeakSummary.platformThreadCheck)
        assertEquals(ThreadCheckStatus.UNRECORDED, report.threadLeakSummary.nativeThreadCheck)
        assertTrue(report.blindSpots.any { "UNRECORDED" in it })
        assertTrue(report.toMarkdown().contains("policyEligibility:** `false`"))
    }

    @Test
    fun `parser fails closed with ERR_INVALID_INPUT on bad schemaVersion policyEligibility true or malformed json`() {
        val inventory = sampleInventory()

        val badVersion = tempDir.resolve("bad-version.jsonl")
        Files.writeString(
            badVersion,
            """{"schemaVersion":2,"type":"session_end","policyEligibility":false,"pid":1,"truncated":false,"droppedObservationCount":0}""",
        )
        val exVersion =
            assertThrows(SbobFailureException::class.java) {
                ResilienceCoverageReconciler.reconcile(inventory, listOf(badVersion))
            }
        assertEquals(ExitCode.ERR_INVALID_INPUT, exVersion.exitCode)

        val badPolicy = tempDir.resolve("bad-policy.jsonl")
        Files.writeString(
            badPolicy,
            """{"schemaVersion":1,"type":"session_end","policyEligibility":true,"pid":1,"truncated":false,"droppedObservationCount":0}""",
        )
        val exPolicy =
            assertThrows(SbobFailureException::class.java) {
                ResilienceCoverageReconciler.reconcile(inventory, listOf(badPolicy))
            }
        assertEquals(ExitCode.ERR_INVALID_INPUT, exPolicy.exitCode)

        val badJson = tempDir.resolve("bad.jsonl")
        Files.writeString(badJson, "{not json")
        val exJson =
            assertThrows(SbobFailureException::class.java) {
                ResilienceCoverageReconciler.reconcile(inventory, listOf(badJson))
            }
        assertEquals(ExitCode.ERR_INVALID_INPUT, exJson.exitCode)

        val badType = tempDir.resolve("bad-type.jsonl")
        Files.writeString(
            badType,
            """{"schemaVersion":1,"type":"unknown_event","policyEligibility":false}""",
        )
        val exType =
            assertThrows(SbobFailureException::class.java) {
                ResilienceCoverageReconciler.reconcile(inventory, listOf(badType))
            }
        assertEquals(ExitCode.ERR_INVALID_INPUT, exType.exitCode)

        val missing = tempDir.resolve("does-not-exist.jsonl")
        val exMissing =
            assertThrows(SbobFailureException::class.java) {
                ResilienceCoverageReconciler.reconcile(inventory, listOf(missing))
            }
        assertEquals(ExitCode.ERR_INVALID_INPUT, exMissing.exitCode)
    }

    @Test
    fun `reconciles 5-state witnesses, resource precedence, tx states, and thread leak summary`() {
        val resLeak =
            resourceSite("com/acme/Repo#leak()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 4)
        val resCleanHappy =
            resourceSite("com/acme/Repo#cleanHappy()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 8)
        val resUnchecked =
            resourceSite("com/acme/Repo#unchecked()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 12)
        val resUnexercised =
            resourceSite("com/acme/Repo#never()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 16)
        val txClean = txBoundary("com/acme/Svc#txClean()V")
        val txViolation = txBoundary("com/acme/Svc#txViolation()V")
        val txSliceOnly = txBoundary("com/acme/Svc#txSliceOnly()V")
        val txHappyOnly = txBoundary("com/acme/Svc#txHappyOnly()V")
        val concSite =
            ConcurrencySite(
                id = ResilienceInventory.computeSiteId("CONC", "com/acme/Svc#spawn()V", "java/lang/Thread#start()V", 2),
                tier = SinkSiteTier.APPLICATION,
                callerMethod = "com/acme/Svc#spawn()V",
                calleeMethod = "java/lang/Thread#start()V",
                bytecodeIndex = 2,
                kind = ConcurrencyKind.RAW_THREAD,
                hygieneTags = listOf(ConcurrencyHygieneTag.DIRECT_THREAD_SPAWN),
            )
        val inventory =
            ResilienceInventory(
                jarName = "svc.jar",
                profileName = "svc",
                canonicalContentSha256 = "b".repeat(64),
                resourceSites = listOf(resLeak, resCleanHappy, resUnchecked, resUnexercised),
                transactionBoundaries = listOf(txClean, txViolation, txSliceOnly, txHappyOnly),
                concurrencySites = listOf(concSite),
            )

        val log = tempDir.resolve("kernelhound-resilience-events-100.jsonl")
        Files.writeString(
            log,
            listOf(
                // Scope 1: fault on txClean root + clean resource + FD/thread checks enabled
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":1,"scopeName":"s1","forbidFdLeaks":true,"forbidThreadLeaks":true,"forbidNativeThreadLeaks":true}""",
                """{"schemaVersion":1,"type":"fault_delivered","policyEligibility":false,"scopeId":1,"syscall":"openat","errno":24,"errnoName":"EMFILE","tid":10,"threadName":"main","isVirtual":false,"matchedFrame":"com/acme/Svc#txClean()V"}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":1,"syscall":"openat","syscallNumber":257,"tid":10,"logicalThreadId":1,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Repo","methodName":"cleanHappy","descriptor":"()V","bytecodeIndex":8}]}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":1,"syscall":"read","syscallNumber":0,"tid":10,"logicalThreadId":1,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"java.io.FileInputStream","methodName":"read"}]}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":1,"syscall":"openat","syscallNumber":257,"tid":10,"logicalThreadId":1,"isVirtual":false,"afterScopeClose":false}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":1,"syscall":"write","syscallNumber":1,"tid":10,"logicalThreadId":1,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Unknown","methodName":"escape"}]}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":1,"syscall":"clone","syscallNumber":56,"tid":10,"logicalThreadId":1,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Svc","methodName":"spawn","descriptor":"()V"}]}""",
                """{"schemaVersion":1,"type":"scope_close","policyEligibility":false,"scopeId":1,"scopeName":"s1"}""",
                // Scope 2: FD leak + txViolation + platform & native thread leaks
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":2,"scopeName":"s2","forbidFdLeaks":true,"forbidThreadLeaks":true,"forbidNativeThreadLeaks":true}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":2,"syscall":"openat","syscallNumber":257,"tid":11,"logicalThreadId":2,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Repo","methodName":"leak","descriptor":"()V","bytecodeIndex":4}]}""",
                """{"schemaVersion":1,"type":"fault_delivered","policyEligibility":false,"scopeId":2,"syscall":"connect","errno":111,"errnoName":"ECONNREFUSED","tid":11,"threadName":"main","isVirtual":false,"matchedFrame":"com/acme/Svc#txViolation()V"}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":2,"rule":"FD_LEAK_DETECTED","syscall":"openat","syscallNumber":257,"tid":11,"afterScopeClose":false,"detail":"fd 7 leaked"}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":2,"rule":"THREAD_LEAK_DETECTED","syscall":"clone","syscallNumber":56,"tid":11,"afterScopeClose":false,"detail":"worker-alpha"}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":2,"rule":"NATIVE_THREAD_LEAK_DETECTED","syscall":"clone","syscallNumber":56,"tid":11,"afterScopeClose":false,"detail":"native-beta"}""",
                """{"schemaVersion":1,"type":"scope_close","policyEligibility":false,"scopeId":2,"scopeName":"s2"}""",
                // Scope 3: slice sink faulted only (tx matched on observation, fault on non-root frame)
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":3,"scopeName":"s3","forbidFdLeaks":false,"forbidThreadLeaks":false,"forbidNativeThreadLeaks":false}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":3,"syscall":"openat","syscallNumber":257,"tid":12,"logicalThreadId":3,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Svc","methodName":"txSliceOnly","descriptor":"()V"}]}""",
                """{"schemaVersion":1,"type":"fault_delivered","policyEligibility":false,"scopeId":3,"syscall":"openat","errno":13,"errnoName":"EACCES","tid":12,"threadName":"main","isVirtual":false,"matchedFrame":"com/acme/Repo#unchecked()V"}""",
                """{"schemaVersion":1,"type":"scope_close","policyEligibility":false,"scopeId":3,"scopeName":"s3"}""",
                // Scope 4: tx happy path only
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":4,"scopeName":"s4","forbidFdLeaks":false,"forbidThreadLeaks":false,"forbidNativeThreadLeaks":false}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":4,"syscall":"read","syscallNumber":0,"tid":13,"logicalThreadId":4,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Svc","methodName":"txHappyOnly","descriptor":"()V"}]}""",
                """{"schemaVersion":1,"type":"scope_close","policyEligibility":false,"scopeId":4,"scopeName":"s4"}""",
                // Scope 0 (unscoped): resource observation produces SHARED_ASYNC_WITNESS
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":0,"syscall":"openat","syscallNumber":257,"tid":14,"logicalThreadId":5,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Repo","methodName":"unchecked","descriptor":"()V","bytecodeIndex":12}]}""",
                """{"schemaVersion":1,"type":"session_end","policyEligibility":false,"pid":100,"truncated":false,"droppedObservationCount":0}""",
            ).joinToString("\n"),
        )

        val report = ResilienceCoverageReconciler.reconcile(inventory, listOf(log))

        assertFalse(report.policyEligibility)
        assertEquals(1, report.eventFileCount)
        assertFalse(report.truncated)

        // All 5 witness kinds exercised
        assertTrue(report.witnessSummary.scopedWitnessCount >= 1)
        assertTrue(report.witnessSummary.sharedAsyncWitnessCount >= 1)
        assertTrue(report.witnessSummary.unattributedAmbientCount >= 1)
        assertTrue(report.witnessSummary.jdkImplicitPlumbingCount >= 1)
        assertTrue(report.witnessSummary.outOfModelEscapeCount >= 1)

        // Resource coverage states
        val resById = report.resources.associateBy { it.siteId }
        assertEquals(ResourceCoverageState.LEAK_DETECTED, resById.getValue(resLeak.id).state)
        assertEquals(ResourceCoverageState.LEAK_CHECKED_CLEAN, resById.getValue(resCleanHappy.id).state)
        assertTrue(resById.getValue(resCleanHappy.id).cleanOnHappyPathOnly)
        assertEquals(ResourceCoverageState.EXERCISED_UNCHECKED, resById.getValue(resUnchecked.id).state)
        assertEquals(setOf("EACCES"), resById.getValue(resUnchecked.id).observedFaultErrnos)
        assertEquals(ResourceCoverageState.UNEXERCISED, resById.getValue(resUnexercised.id).state)

        // Transaction coverage states
        val txById = report.transactions.associateBy { it.siteId }
        assertEquals(TransactionCoverageState.FAULT_INJECTED_CLEAN, txById.getValue(txClean.id).state)
        assertEquals(setOf("EMFILE"), txById.getValue(txClean.id).observedFaultErrnos)
        assertEquals(TransactionCoverageState.FAULT_INJECTED_VIOLATION, txById.getValue(txViolation.id).state)
        assertEquals(TransactionCoverageState.SLICE_SINK_FAULTED_ONLY, txById.getValue(txSliceOnly.id).state)
        assertEquals(TransactionCoverageState.EXERCISED_HAPPY_PATH_ONLY, txById.getValue(txHappyOnly.id).state)

        // Concurrency stays STATIC_ONLY
        assertEquals(ConcurrencyCoverageState.STATIC_ONLY, report.concurrency.single().state)

        // Thread leak summary
        assertEquals(ThreadCheckStatus.LEAK_DETECTED, report.threadLeakSummary.platformThreadCheck)
        assertEquals(ThreadCheckStatus.LEAK_DETECTED, report.threadLeakSummary.nativeThreadCheck)
        assertEquals(listOf("native-beta", "worker-alpha"), report.threadLeakSummary.leakedThreadNames)

        // Recommendations deterministically sorted by (priorityRank ASC, domain ASC, siteId ASC)
        val sorted =
            report.recommendations.sortedWith(compareBy({ it.priorityRank }, { it.domain.ordinal }, { it.siteId }))
        assertEquals(sorted, report.recommendations)
        assertTrue(report.recommendations.first().priorityRank == 1)

        // Deterministic Markdown & JSON output
        assertEquals(report.toJson(), report.toJson())
        val md = report.toMarkdown()
        assertEquals(md, report.toMarkdown())
        assertTrue(md.contains("FAULT_INJECTED_CLEAN"))
        assertTrue(md.contains("FAULT_INJECTED_VIOLATION"))
        assertTrue(md.contains("SLICE_SINK_FAULTED_ONLY"))
        assertTrue(md.contains("LEAK_DETECTED"))
    }

    @Test
    fun `handles truncated overflow and bci=-1 sibling ambiguity`() {
        val sibA = resourceSite("com/acme/Dup#open()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 4)
        val sibB = resourceSite("com/acme/Dup#open()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 20)
        val tx = txBoundary("com/acme/Dup#tx()V")
        val inventory =
            ResilienceInventory(
                jarName = "dup.jar",
                profileName = "dup",
                canonicalContentSha256 = "c".repeat(64),
                resourceSites = listOf(sibA, sibB),
                transactionBoundaries = listOf(tx),
            )
        val log = tempDir.resolve("kernelhound-resilience-events-200.jsonl")
        Files.writeString(
            log,
            listOf(
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":1,"scopeName":"s1","forbidFdLeaks":true,"forbidThreadLeaks":true,"forbidNativeThreadLeaks":true}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":1,"syscall":"openat","syscallNumber":257,"tid":1,"logicalThreadId":1,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Dup","methodName":"open","bytecodeIndex":-1}]}""",
                """{"schemaVersion":1,"type":"fault_delivered","policyEligibility":false,"scopeId":1,"syscall":"openat","errno":24,"errnoName":"EMFILE","tid":1,"threadName":"main","isVirtual":false,"matchedFrame":"com/acme/Dup#tx()V"}""",
                """{"schemaVersion":1,"type":"session_end","policyEligibility":false,"pid":200,"truncated":true,"droppedObservationCount":42}""",
            ).joinToString("\n"),
        )

        val report = ResilienceCoverageReconciler.reconcile(inventory, listOf(log))
        assertTrue(report.truncated)
        assertTrue(report.resources.all { it.state == ResourceCoverageState.AMBIGUOUS_SITE })
        assertTrue(report.resources.all { it.ambiguousSiblingSiteIds.size == 1 })
        assertEquals(ThreadCheckStatus.INCOMPLETE_OVERFLOW, report.threadLeakSummary.platformThreadCheck)
        assertEquals(ThreadCheckStatus.INCOMPLETE_OVERFLOW, report.threadLeakSummary.nativeThreadCheck)
        // Truncated log must NOT claim FAULT_INJECTED_CLEAN
        assertTrue(report.transactions.single().state != TransactionCoverageState.FAULT_INJECTED_CLEAN)
        assertTrue(report.blindSpots.any { "overflow" in it })
        assertTrue(report.blindSpots.any { "AMBIGUOUS_SITE" in it })
    }

    @Test
    fun `truncated log marks exercised non-ambiguous resource as INCOMPLETE_OVERFLOW`() {
        val res = resourceSite("com/acme/Single#open()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 4)
        val inventory =
            ResilienceInventory(
                jarName = "single.jar",
                profileName = "single",
                canonicalContentSha256 = "d".repeat(64),
                resourceSites = listOf(res),
            )
        val log = tempDir.resolve("kernelhound-resilience-events-201.jsonl")
        Files.writeString(
            log,
            listOf(
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":1,"scopeName":"s1","forbidFdLeaks":true,"forbidThreadLeaks":false,"forbidNativeThreadLeaks":false}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":1,"syscall":"openat","syscallNumber":257,"tid":1,"logicalThreadId":1,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Single","methodName":"open","descriptor":"()V","bytecodeIndex":4}]}""",
                """{"schemaVersion":1,"type":"session_end","policyEligibility":false,"pid":201,"truncated":true,"droppedObservationCount":5}""",
            ).joinToString("\n"),
        )
        val report = ResilienceCoverageReconciler.reconcile(inventory, listOf(log))
        assertEquals(ResourceCoverageState.INCOMPLETE_OVERFLOW, report.resources.single().state)
        assertEquals(ThreadCheckStatus.INCOMPLETE_OVERFLOW, report.threadLeakSummary.platformThreadCheck)
    }

    @Test
    fun `observation matchedFrame fallback attributes to SCOPED_WITNESS instead of UNATTRIBUTED_AMBIENT`() {
        val tx = txBoundary("com/acme/Svc#handle()V")
        val res = resourceSite("com/acme/Svc#handle()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 4)
        val inventory =
            ResilienceInventory(
                jarName = "obs.jar",
                profileName = "obs",
                canonicalContentSha256 = "e".repeat(64),
                resourceSites = listOf(res),
                transactionBoundaries = listOf(tx),
            )
        val log = tempDir.resolve("obs-matched-frame.jsonl")
        Files.writeString(
            log,
            listOf(
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":1,"scopeName":"s1","forbidFdLeaks":true,"forbidThreadLeaks":false,"forbidNativeThreadLeaks":false}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":1,"syscall":"openat","syscallNumber":257,"tid":1,"logicalThreadId":1,"isVirtual":false,"afterScopeClose":false,"matchedFrame":"com/acme/Svc#handle()V"}""",
                """{"schemaVersion":1,"type":"session_end","policyEligibility":false,"pid":300,"truncated":false,"droppedObservationCount":0}""",
            ).joinToString("\n"),
        )
        val report = ResilienceCoverageReconciler.reconcile(inventory, listOf(log))
        assertTrue(report.witnessSummary.scopedWitnessCount >= 1)
        assertEquals(0, report.witnessSummary.unattributedAmbientCount)
        assertEquals(ResourceCoverageState.LEAK_CHECKED_CLEAN, report.resources.single().state)
    }

    @Test
    fun `scoped resource is SCOPED_WITNESS and unscoped resource is SHARED_ASYNC_WITNESS`() {
        val scopedRes = resourceSite("com/acme/Repo#scopedOpen()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 4)
        val unscopedRes = resourceSite("com/acme/Repo#unscopedOpen()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 8)
        val inventory =
            ResilienceInventory(
                jarName = "witness.jar",
                profileName = "witness",
                canonicalContentSha256 = "f".repeat(64),
                resourceSites = listOf(scopedRes, unscopedRes),
            )
        val log = tempDir.resolve("witness-kinds.jsonl")
        Files.writeString(
            log,
            listOf(
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":1,"scopeName":"s1","forbidFdLeaks":true,"forbidThreadLeaks":false,"forbidNativeThreadLeaks":false}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":1,"syscall":"openat","syscallNumber":257,"tid":1,"logicalThreadId":1,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Repo","methodName":"scopedOpen","descriptor":"()V","bytecodeIndex":4}]}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":0,"syscall":"openat","syscallNumber":257,"tid":2,"logicalThreadId":2,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Repo","methodName":"unscopedOpen","descriptor":"()V","bytecodeIndex":8}]}""",
                """{"schemaVersion":1,"type":"session_end","policyEligibility":false,"pid":400,"truncated":false,"droppedObservationCount":0}""",
            ).joinToString("\n"),
        )
        val report = ResilienceCoverageReconciler.reconcile(inventory, listOf(log))
        val byId = report.resources.associateBy { it.siteId }
        assertEquals(listOf(ResilienceWitnessKind.SCOPED_WITNESS), byId.getValue(scopedRes.id).witnessKinds)
        assertEquals(ResourceCoverageState.LEAK_CHECKED_CLEAN, byId.getValue(scopedRes.id).state)
        assertEquals(listOf(ResilienceWitnessKind.SHARED_ASYNC_WITNESS), byId.getValue(unscopedRes.id).witnessKinds)
        assertEquals(ResourceCoverageState.EXERCISED_UNCHECKED, byId.getValue(unscopedRes.id).state)
        assertEquals(1, report.witnessSummary.scopedWitnessCount)
        assertEquals(1, report.witnessSummary.sharedAsyncWitnessCount)
        assertTrue(report.blindSpots.any { "scopeId=0" in it })
    }

    @Test
    fun `non-leak violations and scopeId 0 FD_LEAK_DETECTED never trigger false-positive LEAK_DETECTED`() {
        val scopedRes = resourceSite("com/acme/Repo#scopedDisk()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 4)
        val unscopedResA = resourceSite("com/acme/Repo#unscopedA()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 8)
        val unscopedResB = resourceSite("com/acme/Repo#unscopedB()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 12)
        val inventory =
            ResilienceInventory(
                jarName = "noleak.jar",
                profileName = "noleak",
                canonicalContentSha256 = "1".repeat(64),
                resourceSites = listOf(scopedRes, unscopedResA, unscopedResB),
            )
        val log = tempDir.resolve("non-leak-violations.jsonl")
        Files.writeString(
            log,
            listOf(
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":1,"scopeName":"s1","forbidFdLeaks":true,"forbidThreadLeaks":true,"forbidNativeThreadLeaks":true}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":1,"syscall":"openat","syscallNumber":257,"tid":1,"logicalThreadId":1,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Repo","methodName":"scopedDisk","descriptor":"()V","bytecodeIndex":4}]}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":1,"rule":"FORBID_DISK_IO","syscall":"openat","syscallNumber":257,"tid":1,"afterScopeClose":false,"detail":"disk denied"}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":1,"rule":"FORBID_NATIVE_LIBRARY_LOAD","syscall":"openat","syscallNumber":257,"tid":1,"afterScopeClose":false,"detail":"dlopen denied"}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":1,"rule":"CUSTOM_FD_LEAK_NOTE","syscall":"openat","syscallNumber":257,"tid":1,"afterScopeClose":false,"detail":"not an exact rule"}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":1,"rule":"CUSTOM_THREAD_LEAK_NOTE","syscall":"clone","syscallNumber":56,"tid":1,"afterScopeClose":false,"detail":"not an exact rule"}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":1,"rule":"CUSTOM_NATIVE_THREAD_LEAK_NOTE","syscall":"clone","syscallNumber":56,"tid":1,"afterScopeClose":false,"detail":"not an exact rule"}""",
                """{"schemaVersion":1,"type":"scope_close","policyEligibility":false,"scopeId":1,"scopeName":"s1"}""",
                // scopeId=0 bucket with FD_LEAK_DETECTED must NOT propagate to unrelated resource sites
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":0,"syscall":"openat","syscallNumber":257,"tid":2,"logicalThreadId":2,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Repo","methodName":"unscopedA","descriptor":"()V","bytecodeIndex":8}]}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":0,"syscall":"openat","syscallNumber":257,"tid":3,"logicalThreadId":3,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Repo","methodName":"unscopedB","descriptor":"()V","bytecodeIndex":12}]}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":0,"rule":"FD_LEAK_DETECTED","syscall":"openat","syscallNumber":257,"tid":2,"afterScopeClose":false,"detail":"unscoped leak"}""",
                """{"schemaVersion":1,"type":"session_end","policyEligibility":false,"pid":401,"truncated":false,"droppedObservationCount":0}""",
            ).joinToString("\n"),
        )
        val report = ResilienceCoverageReconciler.reconcile(inventory, listOf(log))
        val byId = report.resources.associateBy { it.siteId }
        assertEquals(ResourceCoverageState.LEAK_CHECKED_CLEAN, byId.getValue(scopedRes.id).state)
        assertEquals(ResourceCoverageState.EXERCISED_UNCHECKED, byId.getValue(unscopedResA.id).state)
        assertEquals(ResourceCoverageState.EXERCISED_UNCHECKED, byId.getValue(unscopedResB.id).state)
        assertEquals(ThreadCheckStatus.CHECKED_CLEAN, report.threadLeakSummary.platformThreadCheck)
        assertEquals(ThreadCheckStatus.CHECKED_CLEAN, report.threadLeakSummary.nativeThreadCheck)
        assertTrue(report.blindSpots.any { "scopeId=0" in it })
    }

    @Test
    fun `distinguishes HAPPY_PATH_VIOLATION from FAULT_INJECTED_VIOLATION with correct precedence`() {
        val txHappyViolation = txBoundary("com/acme/Svc#txHappyViolation()V")
        val txFaultViolation = txBoundary("com/acme/Svc#txFaultViolation()V")
        val txBothViolations = txBoundary("com/acme/Svc#txBothViolations()V")
        val txHappyViolationAndCleanFault = txBoundary("com/acme/Svc#txHappyViolationAndCleanFault()V")
        val inventory =
            ResilienceInventory(
                jarName = "violations.jar",
                profileName = "violations",
                canonicalContentSha256 = "2".repeat(64),
                transactionBoundaries = listOf(txHappyViolation, txFaultViolation, txBothViolations, txHappyViolationAndCleanFault),
            )
        val log = tempDir.resolve("happy-vs-fault-violation.jsonl")
        Files.writeString(
            log,
            listOf(
                // Scope 1: non-faulted violation on txHappyViolation -> HAPPY_PATH_VIOLATION
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":1,"scopeName":"happy-leak","forbidFdLeaks":true,"forbidThreadLeaks":false,"forbidNativeThreadLeaks":true}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":1,"syscall":"openat","syscallNumber":257,"tid":1,"logicalThreadId":1,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Svc","methodName":"txHappyViolation","descriptor":"()V"}]}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":1,"rule":"NATIVE_THREAD_LEAK_DETECTED","syscall":"clone","syscallNumber":56,"tid":1,"afterScopeClose":false,"detail":"native-worker-1"}""",
                """{"schemaVersion":1,"type":"scope_close","policyEligibility":false,"scopeId":1,"scopeName":"happy-leak"}""",
                // Scope 2: faulted violation on txFaultViolation -> FAULT_INJECTED_VIOLATION
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":2,"scopeName":"fault-leak","forbidFdLeaks":true,"forbidThreadLeaks":false,"forbidNativeThreadLeaks":false}""",
                """{"schemaVersion":1,"type":"fault_delivered","policyEligibility":false,"scopeId":2,"syscall":"openat","errno":24,"errnoName":"EMFILE","tid":2,"threadName":"main","isVirtual":false,"matchedFrame":"com/acme/Svc#txFaultViolation()V"}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":2,"rule":"FD_LEAK_DETECTED","syscall":"openat","syscallNumber":257,"tid":2,"afterScopeClose":false,"detail":"fd 9 leaked"}""",
                """{"schemaVersion":1,"type":"scope_close","policyEligibility":false,"scopeId":2,"scopeName":"fault-leak"}""",
                // Scope 3 & 4: txBothViolations has happy-path violation AND faulted violation -> FAULT_INJECTED_VIOLATION
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":3,"scopeName":"both-happy","forbidFdLeaks":true,"forbidThreadLeaks":false,"forbidNativeThreadLeaks":false}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":3,"syscall":"openat","syscallNumber":257,"tid":3,"logicalThreadId":3,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Svc","methodName":"txBothViolations","descriptor":"()V"}]}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":3,"rule":"FD_LEAK_DETECTED","syscall":"openat","syscallNumber":257,"tid":3,"afterScopeClose":false,"detail":"fd 10 leaked"}""",
                """{"schemaVersion":1,"type":"scope_close","policyEligibility":false,"scopeId":3,"scopeName":"both-happy"}""",
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":4,"scopeName":"both-fault","forbidFdLeaks":true,"forbidThreadLeaks":false,"forbidNativeThreadLeaks":false}""",
                """{"schemaVersion":1,"type":"fault_delivered","policyEligibility":false,"scopeId":4,"syscall":"connect","errno":111,"errnoName":"ECONNREFUSED","tid":4,"threadName":"main","isVirtual":false,"matchedFrame":"com/acme/Svc#txBothViolations()V"}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":4,"rule":"FD_LEAK_DETECTED","syscall":"connect","syscallNumber":42,"tid":4,"afterScopeClose":false,"detail":"fd 11 leaked"}""",
                """{"schemaVersion":1,"type":"scope_close","policyEligibility":false,"scopeId":4,"scopeName":"both-fault"}""",
                // Scope 5 & 6: txHappyViolationAndCleanFault has happy-path violation AND clean faulted scope -> HAPPY_PATH_VIOLATION
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":5,"scopeName":"vc-happy","forbidFdLeaks":true,"forbidThreadLeaks":false,"forbidNativeThreadLeaks":false}""",
                """{"schemaVersion":1,"type":"observation","policyEligibility":false,"scopeId":5,"syscall":"openat","syscallNumber":257,"tid":5,"logicalThreadId":5,"isVirtual":false,"afterScopeClose":false,"stackTrace":[{"className":"com.acme.Svc","methodName":"txHappyViolationAndCleanFault","descriptor":"()V"}]}""",
                """{"schemaVersion":1,"type":"violation","policyEligibility":false,"scopeId":5,"rule":"FD_LEAK_DETECTED","syscall":"openat","syscallNumber":257,"tid":5,"afterScopeClose":false,"detail":"fd 12 leaked"}""",
                """{"schemaVersion":1,"type":"scope_close","policyEligibility":false,"scopeId":5,"scopeName":"vc-happy"}""",
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":6,"scopeName":"vc-fault-clean","forbidFdLeaks":true,"forbidThreadLeaks":false,"forbidNativeThreadLeaks":false}""",
                """{"schemaVersion":1,"type":"fault_delivered","policyEligibility":false,"scopeId":6,"syscall":"openat","errno":13,"errnoName":"EACCES","tid":6,"threadName":"main","isVirtual":false,"matchedFrame":"com/acme/Svc#txHappyViolationAndCleanFault()V"}""",
                """{"schemaVersion":1,"type":"scope_close","policyEligibility":false,"scopeId":6,"scopeName":"vc-fault-clean"}""",
                """{"schemaVersion":1,"type":"session_end","policyEligibility":false,"pid":402,"truncated":false,"droppedObservationCount":0}""",
            ).joinToString("\n"),
        )

        val report = ResilienceCoverageReconciler.reconcile(inventory, listOf(log))
        val txById = report.transactions.associateBy { it.siteId }

        val happy = txById.getValue(txHappyViolation.id)
        assertEquals(TransactionCoverageState.HAPPY_PATH_VIOLATION, happy.state)
        assertTrue(happy.observedFaultErrnos.isEmpty())
        assertEquals(setOf("NATIVE_THREAD_LEAK_DETECTED"), happy.violationRules)

        val faulted = txById.getValue(txFaultViolation.id)
        assertEquals(TransactionCoverageState.FAULT_INJECTED_VIOLATION, faulted.state)
        assertEquals(setOf("EMFILE"), faulted.observedFaultErrnos)
        assertEquals(setOf("FD_LEAK_DETECTED"), faulted.violationRules)

        val both = txById.getValue(txBothViolations.id)
        assertEquals(TransactionCoverageState.FAULT_INJECTED_VIOLATION, both.state)
        assertEquals(setOf("ECONNREFUSED"), both.observedFaultErrnos)

        val happyAndClean = txById.getValue(txHappyViolationAndCleanFault.id)
        assertEquals(TransactionCoverageState.HAPPY_PATH_VIOLATION, happyAndClean.state)
        assertEquals(setOf("EACCES"), happyAndClean.observedFaultErrnos)

        val md = report.toMarkdown()
        assertTrue(md.contains("HAPPY_PATH_VIOLATION"))
        assertTrue(md.contains("FAULT_INJECTED_VIOLATION"))
        assertTrue(report.recommendations.any { it.siteId == txHappyViolation.id && it.summary == "Fix violation on happy path" })
        assertTrue(report.recommendations.any { it.siteId == txFaultViolation.id && it.summary == "Fix violation under fault injection" })
    }

    private fun sampleInventory(): ResilienceInventory =
        ResilienceInventory(
            jarName = "sample.jar",
            profileName = "sample",
            canonicalContentSha256 = "a".repeat(64),
            resourceSites =
                listOf(resourceSite("com/acme/A#open()V", "java/io/FileInputStream#<init>(Ljava/lang/String;)V", 4)),
            transactionBoundaries = listOf(txBoundary("com/acme/A#tx()V")),
            concurrencySites =
                listOf(
                    ConcurrencySite(
                        id = ResilienceInventory.computeSiteId("CONC", "com/acme/A#bg()V", "java/lang/Thread#start()V", 2),
                        tier = SinkSiteTier.APPLICATION,
                        callerMethod = "com/acme/A#bg()V",
                        calleeMethod = "java/lang/Thread#start()V",
                        bytecodeIndex = 2,
                        kind = ConcurrencyKind.RAW_THREAD,
                    ),
                ),
        )

    private fun resourceSite(
        caller: String,
        callee: String,
        bci: Int,
    ): ResourceSite =
        ResourceSite(
            id = ResilienceInventory.computeSiteId("RES", caller, callee, bci),
            tier = SinkSiteTier.APPLICATION,
            callerMethod = caller,
            calleeMethod = callee,
            bytecodeIndex = bci,
            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
            closeHygiene = CloseHygieneHint.NO_LOCAL_CLOSE_FOUND,
        )

    private fun txBoundary(method: String): TransactionBoundary =
        TransactionBoundary(
            id = ResilienceInventory.computeSiteId("TX", method, TransactionKind.DECLARATIVE_SPRING.name, 0),
            tier = SinkSiteTier.APPLICATION,
            method = method,
            kind = TransactionKind.DECLARATIVE_SPRING,
        )
}
