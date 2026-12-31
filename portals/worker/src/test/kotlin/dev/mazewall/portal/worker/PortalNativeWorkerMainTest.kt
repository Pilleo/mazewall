package dev.mazewall.portal.worker

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Path
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortalNativeWorkerMainTest {
    @Test
    fun `parseArgs parses minimal required arguments with defaults`() {
        val config = PortalNativeWorkerMain.parseArgs(arrayOf("--inherited-fd", "3"))
        assertEquals(3, config.inheritedFd)
        assertEquals(PortalFrame.MAX_PAYLOAD, config.maxRequestBytes)
        assertEquals(PortalFrame.MAX_PAYLOAD, config.maxResponseBytes)
        assertEquals(PortalFrame.MAX_FDS, config.maxCapabilities)
        assertEquals(PortalNativeWorkerMain.DEFAULT_IDLE_TIMEOUT_MS, config.idleTimeoutMs)
        assertFalse(config.allowScratchWrites)
        assertFalse(config.isolatePerCall)
        assertNull(config.landlockCanary)
        assertNull(config.auditCanary)
        assertFalse(config.logSeccompDenials)
        assertNull(config.maxOpenFiles)
    }

    @Test
    fun `parseArgs parses all optional flags including audit-canary, log-seccomp-denials, and max-open-files`() {
        val config =
            PortalNativeWorkerMain.parseArgs(
                arrayOf(
                    "--inherited-fd",
                    "3",
                    "--max-request-bytes",
                    "4096",
                    "--max-response-bytes",
                    "8192",
                    "--max-capabilities",
                    "2",
                    "--idle-timeout-ms",
                    "1500",
                    "--landlock-canary",
                    "/tmp/canary",
                    "--audit-canary",
                    "/tmp/audit-canary",
                    "--log-seccomp-denials",
                    "--max-open-files",
                    "128",
                    "--allow-scratch-writes",
                    "--isolate-per-call",
                ),
            )
        assertEquals(3, config.inheritedFd)
        assertEquals(4096, config.maxRequestBytes)
        assertEquals(8192, config.maxResponseBytes)
        assertEquals(2, config.maxCapabilities)
        assertEquals(1500L, config.idleTimeoutMs)
        assertEquals(Path.of("/tmp/canary"), config.landlockCanary)
        assertEquals(Path.of("/tmp/audit-canary"), config.auditCanary)
        assertTrue(config.logSeccompDenials)
        assertEquals(128, config.maxOpenFiles)
        assertTrue(config.allowScratchWrites)
        assertTrue(config.isolatePerCall)
    }

    @Test
    fun `parseArgs rejects missing invalid duplicate and unknown arguments`() {
        val invalidCases =
            listOf(
                emptyArray(),
                arrayOf("--inherited-fd"),
                arrayOf("--inherited-fd", "abc"),
                arrayOf("--inherited-fd", "4"),
                arrayOf("--inherited-fd", "3", "--inherited-fd", "3"),
                arrayOf("--inherited-fd", "3", "--unknown-flag"),
                arrayOf("--inherited-fd", "3", "--max-request-bytes", "0"),
                arrayOf("--inherited-fd", "3", "--max-request-bytes", "abc"),
                arrayOf("--inherited-fd", "3", "--max-request-bytes", (PortalFrame.MAX_PAYLOAD + 1).toString()),
                arrayOf("--inherited-fd", "3", "--max-response-bytes", "0"),
                arrayOf("--inherited-fd", "3", "--max-capabilities", "-1"),
                arrayOf("--inherited-fd", "3", "--max-capabilities", (PortalFrame.MAX_FDS + 1).toString()),
                arrayOf("--inherited-fd", "3", "--idle-timeout-ms", "0"),
                arrayOf("--inherited-fd", "3", "--idle-timeout-ms", "not-a-number"),
                arrayOf("--inherited-fd", "3", "--landlock-canary", ""),
                arrayOf("--inherited-fd", "3", "--landlock-canary", "--allow-scratch-writes"),
                arrayOf("--inherited-fd", "3", "--audit-canary"),
                arrayOf("--inherited-fd", "3", "--audit-canary", ""),
                arrayOf("--inherited-fd", "3", "--audit-canary", "--log-seccomp-denials"),
                arrayOf("--inherited-fd", "3", "--audit-canary", "/tmp/a", "--audit-canary", "/tmp/b"),
                arrayOf("--inherited-fd", "3", "--log-seccomp-denials", "--log-seccomp-denials"),
                arrayOf("--inherited-fd", "3", "--max-open-files"),
                arrayOf("--inherited-fd", "3", "--max-open-files", "0"),
                arrayOf("--inherited-fd", "3", "--max-open-files", "-5"),
                arrayOf("--inherited-fd", "3", "--max-open-files", "abc"),
                arrayOf("--inherited-fd", "3", "--max-open-files", "64", "--max-open-files", "64"),
                arrayOf("--inherited-fd", "3", "--allow-scratch-writes", "--allow-scratch-writes"),
                arrayOf("--inherited-fd", "3", "--isolate-per-call", "--isolate-per-call"),
            )
        for (args in invalidCases) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for args=${args.toList()}") {
                PortalNativeWorkerMain.parseArgs(args)
            }
        }
    }

    @Test
    fun `dispatchBuiltin echoes payloads and rejects all generated and test probe method IDs`() {
        val payload = "hello-native-wx".toByteArray(Charsets.UTF_8)
        assertContentEquals(payload, PortalNativeWorkerMain.dispatchBuiltin(PortalMethod.Echo, payload, emptyList()))
        for (forbidden in listOf(
            PortalMethod.Generated(1234),
            PortalMethod.Generated(9_001),
            PortalMethod.Generated(9_002),
            PortalMethod.Generated(9_003),
            PortalInternalMethods.NATIVE_TEST_MMAP_WX_PROBE,
            PortalInternalMethods.NATIVE_TEST_ISOLATE_STATIC_SENTINEL,
            PortalInternalMethods.NATIVE_TEST_ISOLATE_EXCEPTION,
        )) {
            assertFailsWith<UnknownPortalMethod> {
                PortalNativeWorkerMain.dispatchBuiltin(forbidden, ByteArray(0), emptyList())
            }
        }
        val extra = PortalNativeWorkerMain.NativeExtraBuiltinDispatch { method, _, _ -> byteArrayOf(method.wire.toByte()) }
        val customDispatcher = PortalNativeWorkerMain.createDispatcher(PortalFrame.MAX_PAYLOAD, LinuxNative.snapshot(), extraBuiltinDispatch = extra)
        assertContentEquals(byteArrayOf(7), customDispatcher.dispatch(PortalMethod.Generated(7), ByteArray(0), emptyList()))
    }

    @Test
    fun `writeBestEffortError handles message null-message and NativeWorkerConfig equality`() {
        val originalErr = System.err
        val buffer = java.io.ByteArrayOutputStream()
        try {
            System.setErr(java.io.PrintStream(buffer, true, Charsets.UTF_8))
            PortalNativeWorkerMain.writeBestEffortError(IllegalStateException("boom"))
            PortalNativeWorkerMain.writeBestEffortError(IllegalStateException())
        } finally {
            System.setErr(originalErr)
        }
        val output = buffer.toString(Charsets.UTF_8)
        assertTrue("boom" in output)
        assertTrue(IllegalStateException::class.java.name in output)

        val base = PortalNativeWorkerMain.NativeWorkerConfig(inheritedFd = 3)
        val same = base.copy()
        assertEquals(base, same)
        assertEquals(base.hashCode(), same.hashCode())
        assertTrue("inheritedFd=3" in base.toString())
        assertEquals(PortalNativeWorkerMain.NativeWorkerConfig(inheritedFd = 3, isolatePerCall = true), base.copy(isolatePerCall = true))
        val (fd, maxReq, maxResp, maxCap, idle, scratch, iso, canary) = base
        assertEquals(3, fd)
        assertEquals(PortalFrame.MAX_PAYLOAD, maxReq)
        assertEquals(PortalFrame.MAX_PAYLOAD, maxResp)
        assertEquals(PortalFrame.MAX_FDS, maxCap)
        assertEquals(PortalNativeWorkerMain.DEFAULT_IDLE_TIMEOUT_MS, idle)
        assertFalse(scratch)
        assertFalse(iso)
        assertNull(canary)
        val customCanary = Path.of("/tmp/test-canary")
        val full = base.copy(landlockCanary = customCanary, allowScratchWrites = true, isolatePerCall = true)
        assertEquals(customCanary, full.landlockCanary)
        assertTrue(full.allowScratchWrites)
        assertTrue(full.isolatePerCall)
        assertTrue(full != base)

        val sleepPayload = ByteBuffer
            .allocate(Int.SIZE_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(1)
            .array()
        val sleepReply = PortalNativeWorkerMain.dispatchBuiltin(PortalMethod.Sleep, sleepPayload, emptyList(), LinuxNative.snapshot())
        assertEquals(0, sleepReply.size)
        val dispatcher = PortalNativeWorkerMain.createDispatcher(PortalFrame.MAX_PAYLOAD, LinuxNative.snapshot())
        val echoed = dispatcher.dispatch(PortalMethod.Echo, byteArrayOf(1, 2, 3), emptyList())
        assertContentEquals(byteArrayOf(1, 2, 3), echoed)
        assertFailsWith<IllegalStateException> {
            PortalNativeWorkerMain.validateConfig(base.copy(isolatePerCall = true))
        }
        assertNull(PortalNativeWorkerMain.validateConfig(base.copy(isolatePerCall = false)))
        assertFailsWith<NoSuchElementException> {
            PortalNativeWorkerMain.dispatchBuiltin(PortalMethod.Checksum, ByteArray(0), emptyList(), LinuxNative.snapshot())
        }
        val strictPolicy = dev.mazewall.enforcer.api.PortalWorkerContainment
            .expectedWorkerPolicy(allowScratchFsWrites = false, allowMmapExec = false)
        PortalNativeWorkerMain.verifyExpectedPolicy(strictPolicy, allowScratchWrites = false)
        assertFailsWith<IllegalStateException> {
            PortalNativeWorkerMain.verifyExpectedPolicy(strictPolicy, allowScratchWrites = true)
        }
        val complete =
            dev.mazewall.enforcer.api.InstallationProgress(
                processWide = true,
                seccompApplied = true,
                landlockApplied = true,
            )
        PortalNativeWorkerMain.validateReceiptFlags(
            fallback = dev.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL,
            processWide = true,
            landlockApplied = true,
            progress = complete,
        )
        val nonFailFallback = dev.mazewall.enforcer.api.Platform.FallbackBehavior.entries
            .first { it != dev.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL }
        val invalidFlags =
            listOf(
                Triple(nonFailFallback, true, complete),
                Triple(dev.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL, false, complete),
                Triple(dev.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL, true, null),
                Triple(
                    dev.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL,
                    true,
                    dev.mazewall.enforcer.api
                    .InstallationProgress(processWide = false, landlockApplied = true, seccompApplied = true),
                ),
                Triple(
                    dev.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL,
                    true,
                    dev.mazewall.enforcer.api
                    .InstallationProgress(processWide = true, landlockApplied = true, seccompApplied = false),
                ),
                Triple(
                    dev.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL,
                    true,
                    dev.mazewall.enforcer.api
                    .InstallationProgress(processWide = true, landlockApplied = false, seccompApplied = true),
                ),
            )
        for ((fb, pw, prog) in invalidFlags) {
            assertFailsWith<IllegalStateException> {
                PortalNativeWorkerMain.validateReceiptFlags(fb, pw, landlockApplied = true, progress = prog)
            }
        }
        assertFailsWith<IllegalStateException> {
            PortalNativeWorkerMain.validateReceiptFlags(
                dev.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL,
                processWide = true,
                landlockApplied = false,
                progress = complete,
            )
        }
    }

    @Test
    fun `hardenProcessStartup disables core dumps, applies maxOpenFiles, and fails closed on native error`() {
        var coreDumpCalls = 0
        var shouldFailCoreDumps = false
        var shouldFailOpenFiles = false
        val appliedLimits = mutableListOf<Pair<Long, Long>>()
        val real = LinuxNative.snapshot()
        val engine =
            object : dev.mazewall.platform.engine.NativeEngine by real {
                override val process: dev.mazewall.platform.engine.NativeProcess =
                    object : dev.mazewall.platform.engine.NativeProcess by real.process {
                        override fun disableCoreDumps(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            coreDumpCalls++
                            return if (shouldFailCoreDumps) {
                                LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.EPERM, -1L)
                            } else {
                                LinuxNative.SyscallResult.Success(0L)
                            }
                        }

                        override fun setOpenFileLimit(
                            soft: Long,
                            hard: Long,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            appliedLimits += soft to hard
                            return if (shouldFailOpenFiles) {
                                LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.EPERM, -1L)
                            } else {
                                LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                    }
            }
        PortalNativeWorkerMain.hardenProcessStartup(engine)
        assertEquals(1, coreDumpCalls)
        assertTrue(appliedLimits.isEmpty())

        PortalNativeWorkerMain.hardenProcessStartup(engine, maxOpenFiles = 64)
        assertEquals(2, coreDumpCalls)
        assertEquals(1, appliedLimits.size)
        assertTrue(appliedLimits.single().first <= 64L && appliedLimits.single().second <= 64L)

        shouldFailOpenFiles = true
        assertFailsWith<dev.mazewall.platform.engine.NativeSyscallException> {
            PortalNativeWorkerMain.hardenProcessStartup(engine, maxOpenFiles = 64)
        }
        shouldFailOpenFiles = false

        shouldFailCoreDumps = true
        assertFailsWith<dev.mazewall.platform.engine.NativeSyscallException> {
            PortalNativeWorkerMain.hardenProcessStartup(engine)
        }
        assertEquals(4, coreDumpCalls)
    }

    @Test
    fun `verifyAuditCanary passes on AccessDeniedException and fails closed if readable`() {
        val dummyPath = Path.of("/tmp/fake-audit-canary")
        PortalNativeWorkerMain.verifyAuditCanary(dummyPath) {
            throw java.nio.file.AccessDeniedException(dummyPath.toString())
        }
        assertFailsWith<IllegalStateException> {
            PortalNativeWorkerMain.verifyAuditCanary(dummyPath) {
                // Simulates an unexpectedly readable audit canary.
            }
        }
    }

    @Test
    fun `PortalNativeWorker adaptDispatcher dispatches Generated methods statically and preserves Echo`() {
        var seenMethodId = -1
        var seenCapCount = -1
        val nativeDispatcher =
            PortalNativeDispatcher { methodId, payload, capabilities ->
                seenMethodId = methodId
                seenCapCount = capabilities.size
                when (methodId) {
                    2_048 -> ("static:" + payload.decodeToString()).encodeToByteArray()
                    else -> throw IllegalArgumentException("unsupported methodId=$methodId")
                }
            }
        val dispatcher =
            PortalNativeWorkerMain.createDispatcher(
                maxResponseBytes = PortalFrame.MAX_PAYLOAD,
                engine = LinuxNative.snapshot(),
                extraBuiltinDispatch = PortalNativeWorker.adaptDispatcher(nativeDispatcher),
            )

        assertContentEquals(
            "static:hello".encodeToByteArray(),
            dispatcher.dispatch(PortalMethod.Generated(2_048), "hello".encodeToByteArray(), emptyList()),
        )
        assertEquals(2_048, seenMethodId)
        assertEquals(0, seenCapCount)

        // Built-in Echo remains available alongside static Generated methods.
        assertContentEquals(
            "echo-ok".encodeToByteArray(),
            dispatcher.dispatch(PortalMethod.Echo, "echo-ok".encodeToByteArray(), emptyList()),
        )

        // Unknown Generated method propagates cleanly from static dispatcher.
        val unknown =
            assertFailsWith<IllegalArgumentException> {
                dispatcher.dispatch(PortalMethod.Generated(9_999), ByteArray(0), emptyList())
            }
        assertTrue(unknown.message.orEmpty().contains("9999"))
    }

    interface MethodIdContract {
        fun add(
            a: Int,
            b: Int,
        ): Int

        fun add(
            a: Long,
            b: Long,
        ): Long
    }

    @Test
    fun `PortalNativeWorker methodId matches schema, bundles pthread trampoline resource, and rejects isolatePerCall with outer dispatcher`() {
        val intAddMethod = MethodIdContract::class.java.getMethod("add", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
        val longAddMethod = MethodIdContract::class.java.getMethod("add", Long::class.javaPrimitiveType, Long::class.javaPrimitiveType)
        assertEquals(
            dev.mazewall.portal.spi.schema.PortalWireSchema
                .methodId(MethodIdContract::class.java, intAddMethod),
            PortalNativeWorker.methodId(MethodIdContract::class.java, "add", Int::class.javaPrimitiveType!!, Int::class.javaPrimitiveType!!),
        )
        assertEquals(
            dev.mazewall.portal.spi.schema.PortalWireSchema
                .methodId(MethodIdContract::class.java, longAddMethod),
            PortalNativeWorker.methodId(MethodIdContract::class.java, "add", Long::class.javaPrimitiveType!!, Long::class.javaPrimitiveType!!),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalNativeWorker.methodId(String::class.java, "length")
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeWorker.methodId(MethodIdContract::class.java, "doesNotExist")
        }

        // Bundled C pthread trampoline resource is packaged inside portals-worker JAR/resources.
        val cSource =
            PortalNativeWorker::class.java.classLoader
                .getResourceAsStream("META-INF/mazewall/native/portal_native_pthread_entry.c")
                ?.bufferedReader(Charsets.UTF_8)
                ?.use { it.readText() }
        assertTrue(cSource != null && "__wrap_main" in cSource, "missing bundled portal_native_pthread_entry.c resource")

        // isolatePerCall=true with outer PortalNativeDispatcher fails closed immediately with clear guidance.
        val unsupported =
            assertFailsWith<UnsupportedOperationException> {
                PortalNativeWorkerMain.validateConfig(
                    config = PortalNativeWorkerMain.NativeWorkerConfig(inheritedFd = 3, isolatePerCall = true),
                    rejectOuterDispatcherWithIsolatePerCall = true,
                )
            }
        assertTrue("NativeIsolateExecutor" in unsupported.message.orEmpty(), unsupported.message)
        assertTrue("PortalRecyclePolicy.OneShot" in unsupported.message.orEmpty(), unsupported.message)
    }

    @Test
    fun `expected-schema-fingerprint parses strictly and validateConfig fails closed on drift while preserving null compat`() {
        val fpA = "sha256:${"a".repeat(64)}"
        val fpB = "sha256:${"b".repeat(64)}"

        val parsed =
            PortalNativeWorkerMain.parseArgs(
                arrayOf("--inherited-fd", "3", "--expected-schema-fingerprint", fpA),
            )
        assertEquals(fpA, parsed.expectedSchemaFingerprint)

        // Malformed / duplicate / missing fingerprint flags fail closed in parseArgs.
        val invalidFpArgs =
            listOf(
                arrayOf("--inherited-fd", "3", "--expected-schema-fingerprint"),
                arrayOf("--inherited-fd", "3", "--expected-schema-fingerprint", ""),
                arrayOf("--inherited-fd", "3", "--expected-schema-fingerprint", "sha256:${"A".repeat(64)}"),
                arrayOf("--inherited-fd", "3", "--expected-schema-fingerprint", "sha256:1234"),
                arrayOf("--inherited-fd", "3", "--expected-schema-fingerprint", "md5:${"a".repeat(64)}"),
                arrayOf("--inherited-fd", "3", "--expected-schema-fingerprint", fpA, "--expected-schema-fingerprint", fpA),
            )
        for (args in invalidFpArgs) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for args=${args.toList()}") {
                PortalNativeWorkerMain.parseArgs(args)
            }
        }

        // Exact match succeeds.
        assertNull(
            PortalNativeWorkerMain.validateConfig(
                config = parsed,
                rejectOuterDispatcherWithIsolatePerCall = true,
                compiledSchemaFingerprint = fpA,
            ),
        )

        // Hand-written worker (compiledSchemaFingerprint == null) remains backward-compatible.
        assertNull(
            PortalNativeWorkerMain.validateConfig(
                config = parsed,
                rejectOuterDispatcherWithIsolatePerCall = true,
                compiledSchemaFingerprint = null,
            ),
        )

        // Direct launch without --expected-schema-fingerprint accepts valid compiled fingerprint.
        assertNull(
            PortalNativeWorkerMain.validateConfig(
                config = PortalNativeWorkerMain.NativeWorkerConfig(inheritedFd = 3),
                rejectOuterDispatcherWithIsolatePerCall = true,
                compiledSchemaFingerprint = fpA,
            ),
        )

        // Drift fails closed early with both expected & compiled fingerprints surfaced.
        val drift =
            assertFailsWith<IllegalStateException> {
                PortalNativeWorkerMain.validateConfig(
                    config = parsed,
                    rejectOuterDispatcherWithIsolatePerCall = true,
                    compiledSchemaFingerprint = fpB,
                )
            }
        assertTrue(fpA in drift.message.orEmpty(), drift.message)
        assertTrue(fpB in drift.message.orEmpty(), drift.message)

        // Malformed compiled fingerprint fails closed.
        assertFailsWith<IllegalArgumentException> {
            PortalNativeWorkerMain.validateConfig(
                config = parsed,
                rejectOuterDispatcherWithIsolatePerCall = true,
                compiledSchemaFingerprint = "invalid",
            )
        }
    }
}
