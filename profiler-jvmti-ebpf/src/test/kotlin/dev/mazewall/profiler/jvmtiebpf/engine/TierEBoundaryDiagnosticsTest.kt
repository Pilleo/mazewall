package dev.mazewall.profiler.jvmtiebpf.engine

import dev.mazewall.ffi.memory.native
import dev.mazewall.platform.engine.LinuxNative.SyscallResult
import dev.mazewall.platform.engine.NativeSyscallException
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.foreign.ValueLayout
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

@dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
class TierEBoundaryDiagnosticsTest {
    @Test
    fun liveControlAllowsPollingInflightAndInterleavedCounters() {
        for (counts in listOf(
            listOf(12L, 11, 10, 9, 0, 0, 3, 2),
            listOf(1L, 0, 3, 4, 0, 0, 2, 1),
            listOf(5L, 4, 2, 3, 0, 0, 0, 1),
        )) {
            val bytes = ByteBuffer.allocate(128).order(ByteOrder.LITTLE_ENDIAN)
            counts.forEachIndexed { index, value -> bytes.putLong(index * 8, value) }
            assertEquals(
                BoundaryDiagnosticControl(counts[0], counts[1], counts[2], counts[3], counts[4], counts[5], counts[6], counts[7]),
                decodeLiveBoundaryControl(bytes.array()),
            )
        }
    }

    @Test
    fun liveControlRejectsLossExhaustionUnknownAndReservedData() {
        for ((offset, value) in (0 until 8).map { it * 8 to -1L } +
            listOf(
            0 to 32768L,
                8 to 32768L,
                16 to 32769L,
                24 to 32769L,
            32 to 1L,
                40 to 1L,
                64 to 1L,
                120 to 1L,
        )) {
            val bytes = ByteArray(128)
            ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putLong(offset, value)
            assertFailsWith<IllegalArgumentException>("offset=$offset value=$value") { decodeLiveBoundaryControl(bytes) }
        }
        for (size in listOf(0, 127, 129)) {
            assertFailsWith<IllegalArgumentException> { decodeLiveBoundaryControl(ByteArray(size)) }
        }
    }

    @Test
    fun capacityAndAttemptedCountsReconcile() {
        val bytes = image().copyOf(256 + 32768 * 112)
        bytes.fill(0, 256)
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        b
            .putLong(128, 32769)
            .putLong(136, 32768)
            .putLong(144, 0)
            .putLong(152, 0)
            .putLong(160, 1)
        val snapshot = decodeBoundaryDiagnostics(bytes)
        assertEquals(32768, snapshot.records.size)
        assertEquals(snapshot.control.attempted, snapshot.control.reserved + snapshot.control.drops)
        assertFalse(snapshot.complete)
    }

    @Test
    fun daemonOptInIsStrictAndRegisteredOnly() {
        fun config(
            env: Map<String, String>,
            registered: Boolean = true,
        ) = dev.mazewall.profiler.jvmtiebpf.daemon
            .boundaryDiagnosticsFromEnvironment(env, registered)
        assertEquals(null, config(emptyMap(), false))
        assertEquals(null, config(mapOf("TIER_E_TEST_BOUNDARY_DIAGNOSTICS" to ""), false))
        val enabled = mapOf("TIER_E_TEST_BOUNDARY_DIAGNOSTICS" to "1", "TIER_E_ALL_TARGET_CAPTURE" to "1")
        assertEquals(Path.of("/fixture/evidence/boundary.bpfdiag"), config(enabled)?.output)
        assertFailsWith<IllegalArgumentException> { config(enabled, false) }
        for ((key, value) in listOf(
            "TIER_E_TEST_BOUNDARY_DIAGNOSTICS" to "true",
                "TIER_E_ALL_TARGET_CAPTURE" to "0",
                "TIER_E_MARKER_VERSION" to "v2",
                "TIER_E_COVERAGE_RECOVERY_MODE" to "recover",
            "TIER_E_BENCHMARK_PHASES" to "1",
                "TIER_E_SPLIT_BENCHMARK" to "1",
        )) {
            assertFailsWith<IllegalArgumentException> { config(enabled + (key to value)) }
        }
        assertFailsWith<IllegalArgumentException> { BoundaryDiagnosticConfig(Path.of("boundary.bpfdiag")) }
        assertFailsWith<IllegalArgumentException> { BoundaryDiagnosticConfig(directory.resolve("boundary.bpfdiag")) }
    }

    @Test
    fun decodedRecordsAndWordsAreImmutableOwnedCopies() {
        val bytes = image()
        val snapshot = decodeBoundaryDiagnostics(bytes)
        bytes.fill(0)
        assertEquals(ULong.MAX_VALUE, snapshot.records.single().rawId)
        assertFailsWith<UnsupportedOperationException> { (snapshot.records as MutableList).clear() }
        assertFailsWith<UnsupportedOperationException> { (snapshot.records.single().words as MutableList)[0] = 0uL }
    }

    @Test
    fun attemptedButUnaccountedRecordsCannotProveAbsence() {
        val bytes = image().copyOf(256)
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        b.putLong(136, 0).putLong(144, 0).putLong(152, 0)
        assertFalse(decodeBoundaryDiagnostics(bytes).complete)
    }

    @Test
    fun readFailureRetainsPartialTemporaryAndIdentity() {
        val output = directory.resolve("failed-read.bpfdiag")
        val failure = java.io.IOException("map lookup denied")
        assertSame(
            failure,
            assertFailsWith<java.io.IOException> {
            streamBoundaryDiagnostics(output, 1, 2, true, true, { control, _, buffer ->
                if (control) buffer.putLong(0, 1).putLong(8, 1) else throw failure
            })
        },
        )
        assertFalse(Files.exists(output))
        assertEquals(256L, Files.size(output.resolveSibling("${output.fileName}.tmp")))
    }

    @Test
    fun unknownActualAllocationFailsBeforeInstallationAndClosesBothFds() {
        val native = MapAcquisitionNative(failSecondMap = false)
        val engine = TierEbpfEngine(native, BoundaryDiagnosticConfig(Path.of("/fixture/evidence/boundary.bpfdiag")))
        val failure = assertFailsWith<IllegalArgumentException> {
            engine.install(
                12345,
                0x4d5a,
                dev.mazewall.profiler.jvmtiebpf.attribution
            .TierEOptions(allTargetCapture = true),
            )
        }
        assertTrue(failure.message.orEmpty().contains("map_type"))
        engine.close()
        assertEquals(2, native.acquired.size)
        assertEquals(native.acquired, native.closed)
    }

    @Test
    fun allocationRequiresActualBoundedKernelAccounting() {
        val records = "map_type:\t2\nvalue_size:\t112\nmax_entries:\t32768\nmemlock:\t3674112\n"
        val control = "map_type:\t2\nvalue_size:\t128\nmax_entries:\t1\nmemlock:\t4096\n"
        assertEquals(3678208L, boundaryAllocatedBytes(records, control))
        assertFailsWith<IllegalArgumentException> { boundaryAllocatedBytes(records.replace("memlock:", "unknown:"), control) }
        assertFailsWith<IllegalArgumentException> { boundaryAllocatedBytes(records.replace("3674112", "4000000"), control) }
        assertFailsWith<IllegalArgumentException> { boundaryAllocatedBytes(records.replace("3674112", "9223372036854775807"), control) }
        assertFailsWith<IllegalArgumentException> { boundaryAllocatedBytes(records.replace("112", "128"), control) }
    }

    @Test
    fun diagnosticOffAcquiresNoMaps() {
        val native = MapAcquisitionNative()
        val engine = TierEbpfEngine(native)
        assertFailsWith<IllegalStateException> { engine.install(12345) }
        engine.exportBoundaryDiagnostics(false, false)
        assertEquals(emptyList(), native.mapSizes)
        assertEquals(emptyList(), native.closed)
    }

    @Test
    fun secondMapFailureClosesActualAcquiredFdOnce() {
        val native = MapAcquisitionNative()
        val engine = TierEbpfEngine(native, BoundaryDiagnosticConfig(Path.of("/fixture/evidence/boundary.bpfdiag")))
        assertFailsWith<NativeSyscallException> {
            engine.install(
                12345,
                0x4d5a,
                dev.mazewall.profiler.jvmtiebpf.attribution
            .TierEOptions(allTargetCapture = true),
            )
        }
        engine.close()
        engine.close()
        assertEquals(listOf(112, 128), native.mapSizes)
        assertEquals(1, native.acquired.size)
        assertEquals(native.acquired, native.closed)
    }

    private class MapAcquisitionNative(
        private val failSecondMap: Boolean = true,
    ) : dev.mazewall.enforcer.api.MockNativeEngine() {
        val mapSizes = mutableListOf<Int>()
        val acquired = mutableListOf<Long>()
        val closed = mutableListOf<Long>()

        override fun syscall(
            nr: Long,
            a1: dev.mazewall.platform.syscall.NativeArg,
            a2: dev.mazewall.platform.syscall.NativeArg,
            a3: dev.mazewall.platform.syscall.NativeArg,
            a4: dev.mazewall.platform.syscall.NativeArg,
            a5: dev.mazewall.platform.syscall.NativeArg,
            a6: dev.mazewall.platform.syscall.NativeArg,
        ): dev.mazewall.platform.engine.LinuxNative.SyscallResult<Long, dev.mazewall.platform.engine.LinuxNative.SyscallHandledState.Unhandled> {
            if (nr == dev.mazewall.platform.syscall.Arch
                .current()
                .close
                .toLong()
            ) {
                closed += a1.asLong
                return dev.mazewall.ffi.internal.RealNativeEngine
                    .syscall(nr, a1, a2, a3, a4, a5, a6)
            }
            check(
                nr == dev.mazewall.platform.syscall.Syscall.BPF
                .numberFor(
                    dev.mazewall.platform.syscall.Arch
                    .current(),
                ).toLong(),
            )
            if (a1.asLong == 0L) {
                val attr = (a2 as dev.mazewall.platform.syscall.NativeArg.MemoryArg).value.native
                mapSizes += attr.get(java.lang.foreign.ValueLayout.JAVA_INT, 8)
                if (mapSizes.size == 1 || (!failSecondMap && mapSizes.size == 2)) {
                    return dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                        val result = dev.mazewall.platform.engine.LinuxNative.fileSystem
                            .open(
                                arena.allocateFrom("/dev/null"),
                                dev.mazewall.platform.lifecycle
                                .OpenFlags(0),
                            )
                        if (result is dev.mazewall.platform.engine.LinuxNative.SyscallResult.Success) acquired += result.value
                        result
                    }
                }
            }
            if (a1.asLong == 1L) {
                val attr = (a2 as dev.mazewall.platform.syscall.NativeArg.MemoryArg).value.native
                attr.get(ValueLayout.ADDRESS, 16).reinterpret(128).fill(0)
                return SyscallResult.Success(0L)
            }
            return dev.mazewall.platform.engine.LinuxNative.SyscallResult
                .Error(5, -1)
        }
    }

    @TempDir
    lateinit var directory: Path

    @Test
    fun streamingExportDoesNotMirrorArray() {
        val output = directory.resolve("boundary.bpfdiag")
        var buffer: ByteBuffer? = null
        val reads = mutableListOf<Int>()
        streamBoundaryDiagnostics(output, 0x4d5a, 12345, true, true, { control, index, destination ->
            if (buffer == null) buffer = destination else assertSame(buffer, destination)
            assertEquals(128, destination.capacity())
            if (control) {
                destination
                    .putLong(0, 32769)
                    .putLong(8, 32768)
                    .putLong(16, 0)
                    .putLong(24, 0)
                    .putLong(32, 1)
            } else {
                assertTrue(index in 0 until 32768)
                reads += index
                destination.putInt(0, if (index == 0) 1 else 0).putInt(4, 2)
            }
        })
        assertEquals(32768, reads.size)
        val snapshot = decodeBoundaryDiagnostics(Files.readAllBytes(output))
        assertEquals(32769L, snapshot.control.attempted)
        assertEquals(1, snapshot.records.first().commit)
        assertFalse(snapshot.complete)
        assertEquals(setOf(java.nio.file.attribute.PosixFilePermission.OWNER_READ, java.nio.file.attribute.PosixFilePermission.OWNER_WRITE), Files.getPosixFilePermissions(output))
    }

    @Test
    fun failedPublishKeepsTemporaryAndOriginalError() {
        val output = directory.resolve("boundary.bpfdiag")
        val failure = java.io.IOException("publication denied")
        val thrown = assertFailsWith<java.io.IOException> {
            streamBoundaryDiagnostics(output, 1, 2, false, false, { _, _, _ -> }, { _, _ -> throw failure })
        }
        assertSame(failure, thrown)
        assertFalse(Files.exists(output))
        assertEquals(256L, Files.size(directory.resolve("boundary.bpfdiag.tmp")))
    }

    @Test
    fun publicationNeverReplacesExistingOrSymlinkDestination() {
        for (symlink in listOf(false, true)) {
            val output = directory.resolve("boundary-$symlink.bpfdiag")
            val original = directory.resolve("original-$symlink")
            Files.writeString(original, "retained")
            if (symlink) Files.createSymbolicLink(output, original) else Files.writeString(output, "retained")
            assertFailsWith<java.nio.file.FileAlreadyExistsException> {
                streamBoundaryDiagnostics(output, 1, 2, true, true, { _, _, _ -> })
            }
            assertEquals("retained", Files.readString(output))
            assertEquals("retained", Files.readString(original))
            assertTrue(Files.exists(output.resolveSibling("${output.fileName}.tmp")))
        }
    }

    private fun image(commit: Int = 3): ByteArray =
        ByteArray(256 + 112).also { bytes ->
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        b
            .put(byteArrayOf(77, 90, 66, 68))
            .putShort(1)
            .putShort(128)
            .putInt(112)
            .putInt(32768)
        b
            .putLong(0x4d5a)
            .putLong(12345)
            .putInt(1)
            .putInt(1)
        b.position(128)
        b
            .putLong(1)
            .putLong(1)
            .putLong(1)
            .putLong(if (commit == 3) 1 else 0)
        b.position(256)
        b
            .putInt(commit)
            .putInt(2)
            .putLong(11)
            .putLong(12345L shl 32 or 17)
            .putLong(-1)
        b.putLong(123).putLong(9)
        repeat(6) { b.putLong(100L + it) }
        b
            .putInt(29)
            .putInt(7)
            .putInt(8)
            .putInt(1023)
    }

    @Test
    fun exactOffsetsAndStageEncodings() {
        val snapshot = decodeBoundaryDiagnostics(image())
        assertEquals(0x4d5aL, snapshot.session)
        assertEquals(12345L, snapshot.targetTgid)
        val row = snapshot.records.single()
        assertEquals(ULong.MAX_VALUE, row.rawId)
        assertEquals(123uL, row.invocation)
        assertEquals(9uL, row.sequence)
        assertEquals((100uL..105uL).toList(), row.words)
        assertEquals(BoundaryStage.MAIN_ACTIVE_COUNTER_REACHED, row.stage)
        assertEquals(7u, row.generation)
        assertEquals(8u, row.aux)
        assertEquals(1023u, row.validFields)
        assertEquals(listOf(0) + (1..10).toList() + (20..30).toList(), BoundaryStage.entries.map { it.encoding })
    }

    @Test
    fun uncommittedSlotIsIncomplete() {
        for (commit in listOf(0, 1)) {
            val snapshot = decodeBoundaryDiagnostics(image(commit))
            assertEquals(commit, snapshot.records.single().commit)
            assertFalse(snapshot.complete)
        }
    }

    @Test
    fun terminalEntryStageIsRejected() {
        val bytes = image()
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putInt(352, BoundaryStage.ENTRY.encoding)
        assertFailsWith<IllegalArgumentException> { decodeBoundaryDiagnostics(bytes) }
    }

    @Test
    fun mainPlaneWithMarkerTerminalStageIsRejected() {
        val bytes = image()
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putInt(352, BoundaryStage.MARKER_SET.encoding)
        assertFailsWith<IllegalArgumentException> { decodeBoundaryDiagnostics(bytes) }
    }

    @Test
    fun markerPlaneWithMainTerminalStageIsRejected() {
        val bytes = image()
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putInt(260, 1)
        assertFailsWith<IllegalArgumentException> { decodeBoundaryDiagnostics(bytes) }
    }

    @Test
    fun matchingTerminalStagesAndInterruptedStageWritesRemainReadable() {
        for (stage in BoundaryStage.entries.filter { it != BoundaryStage.ENTRY }) {
            val plane = if (stage.encoding in 1..10) 1 else 2
            for (commit in listOf(1, 3)) {
                val bytes = image(commit)
                ByteBuffer
                    .wrap(bytes)
                    .order(ByteOrder.LITTLE_ENDIAN)
                    .putInt(260, plane)
                    .putInt(352, stage.encoding)
                val snapshot = decodeBoundaryDiagnostics(bytes)
                assertEquals(stage, snapshot.records.single().stage)
                assertEquals(plane, snapshot.records.single().plane)
                assertEquals(commit, snapshot.records.single().commit)
                assertEquals(commit == 3, snapshot.complete)
            }
        }
    }

    @Test
    fun rejectsOverflowAndMalformedImages() {
        assertFailsWith<IllegalArgumentException> { decodeBoundaryDiagnostics(image().copyOf(367)) }
        for (offset in listOf(12, 128, 136)) {
            val bad = image()
            ByteBuffer.wrap(bad).order(ByteOrder.LITTLE_ENDIAN).putLong(offset, -1)
            assertFailsWith<IllegalArgumentException> { decodeBoundaryDiagnostics(bad) }
        }
    }
}
