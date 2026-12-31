package dev.mazewall.ci

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.time.Instant

class GhCliClientTest {
    @Test
    fun `JsonParser handles valid objects, lists, invalid JSON, and bad instants`() {
        assertTrue(JsonParser.parse("{bad: [1").isFailure)
        val parsed = JsonParser.parse("""{"s":"ok","n":42,"t":"2026-12-18T00:00:00Z","badT":"not-ts","arr":[1,2]}""").getOrThrow()
        val map = JsonParser.asMap(parsed)!!
        assertEquals("ok", JsonParser.stringField(map, "s"))
        assertEquals(42L, JsonParser.longField(map, "n"))
        assertEquals(42, JsonParser.intField(map, "n"))
        assertEquals(Instant.parse("2026-12-18T00:00:00Z"), JsonParser.instantField(map, "t"))
        assertNull(JsonParser.instantField(map, "badT"))
        assertNull(JsonParser.asMap("not-map"))
        assertEquals(listOf(1, 2), JsonParser.asList(map["arr"]))
    }

    @Test
    fun `GhCliClient parses GitHub API JSON payloads and classifies failures`() {
        fun utf8(s: String) = s.toByteArray(Charsets.UTF_8)

        val client =
            GhCliClient { args ->
                when {
                    args.firstOrNull() == "repo" -> ProcessOutcome(0, utf8("""{"nameWithOwner":"Pilleo/mazewall"}"""), ByteArray(0))
                    args.getOrNull(1) == "--method" && args.last().endsWith("/404") ->
                        ProcessOutcome(1, ByteArray(0), utf8("HTTP 404: Not Found"))
                    args.getOrNull(1) == "--method" && args.last().endsWith("/500") ->
                        ProcessOutcome(1, ByteArray(0), utf8("HTTP 500"))
                    args.getOrNull(1) == "--method" -> ProcessOutcome(0, ByteArray(0), ByteArray(0))
                    args.last().contains("actions/caches") ->
                        ProcessOutcome(
                            0,
                            utf8(
                                """[{"actions_caches":[{"id":7,"key":"podman-runner-v2-a","ref":"refs/heads/master","size_in_bytes":1024,"created_at":"2026-12-18T00:00:00Z"}]}]""",
                            ),
                            ByteArray(0),
                        )
                    args.last().contains("actions/runs?status=in_progress") ->
                        ProcessOutcome(
                            0,
                            utf8(
                                """{"total_count":3,"workflow_runs":[{"id":1,"path":".github/workflows/ci.yml","name":"CI"},{"id":2,"path":".github/workflows/cache-cleanup.yml","name":"Cleanup Closed PR Caches"},{"id":3,"path":".github/workflows/nightly-mutation.yml","name":"Nightly Mutation"}]}""",
                            ),
                            ByteArray(0),
                        )
                    args.last().contains("actions/runs?status=queued") ->
                        ProcessOutcome(
                            0,
                            utf8(
                                """{"total_count":3,"workflow_runs":[{"id":4,"path":".github/workflows/ci.yml","name":"CI"},{"id":5,"path":".github/workflows/other.yml","name":"Cleanup Closed PR Caches"}]}""",
                            ),
                            ByteArray(0),
                        )
                    args.last().contains("workflows/ci.yml/runs") ->
                        ProcessOutcome(
                            0,
                            utf8(
                                """{"workflow_runs":[{"id":99,"event":"push","head_branch":"master","status":"completed","conclusion":"success","run_attempt":2,"created_at":"2026-12-18T00:00:00Z","updated_at":"2026-12-18T00:05:00Z","display_title":"PR"}]}""",
                            ),
                            ByteArray(0),
                        )
                    args.last().contains("/attempts/2/jobs") ->
                        ProcessOutcome(
                            0,
                            utf8(
                                """{"jobs":[{"id":5,"name":"Core","conclusion":"success","started_at":"2026-12-18T00:00:00Z","completed_at":"2026-12-18T00:01:00Z","steps":[{"name":"Run","conclusion":"success"}]}]}""",
                            ),
                            ByteArray(0),
                        )
                    args.last() == "rate_limit" ->
                        ProcessOutcome(0, utf8("""{"resources":{"core":{"remaining":4200}}}"""), ByteArray(0))
                    else -> ProcessOutcome(1, ByteArray(0), utf8("unexpected args: $args"))
                }
            }

        assertEquals("Pilleo/mazewall", client.resolveDefaultRepo().getOrThrow())
        val caches = client.listCaches("Pilleo/mazewall").getOrThrow()
        assertEquals(1, caches.size)
        assertEquals(7L, caches.single().id)
        assertEquals(DeleteCacheResult.Deleted, client.deleteCache("Pilleo/mazewall", 7L))
        assertEquals(DeleteCacheResult.AlreadyGone, client.deleteCache("Pilleo/mazewall", 404L))
        assertTrue(client.deleteCache("Pilleo/mazewall", 500L) is DeleteCacheResult.Failed)
        assertEquals(4, client.countActiveRuns("Pilleo/mazewall", "master").getOrThrow())
        assertEquals(3, client.countActiveRuns("Pilleo/mazewall", "master", excludeRunId = 1L).getOrThrow())
        val runs = client.listWorkflowRuns("Pilleo/mazewall", "ci.yml", 10).getOrThrow()
        assertEquals(2, runs.single().runAttempt)
        assertEquals("master", runs.single().headBranch)
        val jobs = client.listRunJobs("Pilleo/mazewall", 99L, 2).getOrThrow()
        val job = jobs.single()
        assertEquals("Core", job.name)
        assertEquals("Run", job.steps.single().name)
        assertEquals(4200, client.coreRateLimitRemaining().getOrThrow())
    }

    @Test
    fun `GhCliClient fails closed on non-zero exit codes and malformed payloads`() {
        val failingClient = GhCliClient { ProcessOutcome(1, ByteArray(0), "boom".toByteArray()) }
        assertTrue(failingClient.resolveDefaultRepo().isFailure)
        assertTrue(failingClient.listCaches("o/r").isFailure)
        assertTrue(failingClient.countActiveRuns("o/r", "master").isFailure)
        assertTrue(failingClient.listWorkflowRuns("o/r", "ci.yml", 5).isFailure)
        assertTrue(failingClient.listRunJobs("o/r", 1L, 1).isFailure)
        assertTrue(failingClient.coreRateLimitRemaining().isFailure)

        val badJsonClient = GhCliClient { ProcessOutcome(0, "not-an-object".toByteArray(), ByteArray(0)) }
        assertTrue(badJsonClient.resolveDefaultRepo().isFailure)
        assertTrue(badJsonClient.listCaches("o/r").isFailure)
        assertTrue(badJsonClient.countActiveRuns("o/r", "master").isFailure)
        assertTrue(badJsonClient.listWorkflowRuns("o/r", "ci.yml", 5).isFailure)
        assertTrue(badJsonClient.listRunJobs("o/r", 1L, 1).isFailure)
        assertTrue(badJsonClient.coreRateLimitRemaining().isFailure)
    }
}
