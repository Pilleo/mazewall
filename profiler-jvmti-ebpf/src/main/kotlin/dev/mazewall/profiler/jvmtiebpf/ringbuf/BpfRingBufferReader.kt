package dev.mazewall.profiler.jvmtiebpf.ringbuf

import dev.mazewall.platform.engine.NativeMapping
import dev.mazewall.platform.engine.RawSyscallOperations
import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.nio.file.Files
import java.nio.file.Path

/** Deterministic userspace consumer for a Linux `BPF_MAP_TYPE_RINGBUF`. */
internal enum class BpfRingBufferRecordKind { READY, BUSY, DISCARDED }

// SUPPRESSION-RATIONALE: Mapping rollback must retain every native failure, including linkage errors, while closing already-mapped segments.
@Suppress("TooGenericExceptionCaught")
internal class BpfRingBufferReader(
    private val native: RawSyscallOperations,
    mapFd: Int,
    private val capacity: Long,
    allowedRecordSizes: Set<Int>,
) : AutoCloseable {
    constructor(
        native: RawSyscallOperations,
        mapFd: Int,
        capacity: Long,
        recordSize: Int,
    ) : this(native, mapFd, capacity, setOf(recordSize))

    private val validatedCapacity = capacity.also {
        require(it > 0 && it.countOneBits() == 1) { "ring-buffer capacity must be a power of two" }
    }
    private val validatedRecordSizes =
        allowedRecordSizes
            .also { sizes ->
                require(sizes.isNotEmpty() && sizes.all { it > 0 }) { "allowed record sizes must be non-empty and positive" }
            }.toSet()
    private val pageSize = linuxPageSize()
    private val arena = Arena.ofShared()
    private val producerMappingSize = pageSize + validatedCapacity * 2
    private val consumerMapping: NativeMapping
    private val producerMapping: NativeMapping
    private val consumer: MemorySegment
    private val producer: MemorySegment
    private var producerMapped = false
    private var consumerMapped = false
    private var arenaClosed = false

    init {
        val acquired = mapBoth(mapFd)
        consumerMapping = acquired.first
        producerMapping = acquired.second
        consumerMapped = true
        producerMapped = true
        try {
            consumer = MemorySegment.ofAddress(consumerMapping.address).reinterpret(pageSize, arena, null)
            producer = MemorySegment.ofAddress(producerMapping.address).reinterpret(producerMappingSize, arena, null)
        } catch (failure: Throwable) {
            dev.mazewall.platform.fd.FailureBoundary
                .captureThrowable { close() }
                ?.let(failure::addSuppressed)
            throw failure
        }
    }

    /** Returns copied records committed at the instant the producer position is acquired. */
    fun drain(): List<ByteArray> {
        var position = LONG_HANDLE.getAcquire(consumer, 0L) as Long
        val producerPosition = LONG_HANDLE.getAcquire(producer, 0L) as Long
        val records = ArrayList<ByteArray>()
        while (position < producerPosition) {
            val recordOffset = pageSize + (position and (capacity - 1))
            val lengthWord = INT_HANDLE.getAcquire(producer, recordOffset) as Int
            val kind = classify(lengthWord)
            if (kind == BpfRingBufferRecordKind.BUSY) {
                break
            }
            val length = lengthWord and LENGTH_MASK
            check(length in validatedRecordSizes) { "unexpected BPF ring record size $length (expected one of $validatedRecordSizes)" }
            if (kind == BpfRingBufferRecordKind.READY) {
                records += producer.asSlice(recordOffset + HEADER_SIZE, length.toLong()).toArray(ValueLayout.JAVA_BYTE)
            }
            position += alignedRecordSize(length)
        }
        LONG_HANDLE.setRelease(consumer, 0L, position)
        return records
    }

    /**
     * Decodes each committed payload before advancing the consumer position.
     * [decode] must return owned state and must not retain the supplied mapped slice.
     */
    internal fun <T> drainDecoded(decode: (MemorySegment) -> T): List<T> {
        var position = LONG_HANDLE.getAcquire(consumer, 0L) as Long
        val producerPosition = LONG_HANDLE.getAcquire(producer, 0L) as Long
        val records = ArrayList<T>()
        while (position < producerPosition) {
            val recordOffset = pageSize + (position and (capacity - 1))
            val lengthWord = INT_HANDLE.getAcquire(producer, recordOffset) as Int
            val kind = classify(lengthWord)
            if (kind == BpfRingBufferRecordKind.BUSY) {
                break
            }
            val length = lengthWord and LENGTH_MASK
            check(length in validatedRecordSizes) { "unexpected BPF ring record size $length (expected one of $validatedRecordSizes)" }
            if (kind == BpfRingBufferRecordKind.READY) {
                records += decode(producer.asSlice(recordOffset + HEADER_SIZE, length.toLong()))
            }
            position += alignedRecordSize(length)
        }
        LONG_HANDLE.setRelease(consumer, 0L, position)
        return records
    }

    @Synchronized
    override fun close() {
        var failure: Throwable? = null
        if (producerMapped) {
            failure =
                dev.mazewall.platform.fd.FailureBoundary.captureThrowable {
                    producerMapping.close()
                    producerMapped = false
                }
        }
        if (consumerMapped) {
            dev.mazewall.platform.fd.FailureBoundary
                .captureThrowable {
                    consumerMapping.close()
                    consumerMapped = false
                }?.let { unmapFailure ->
                    failure?.addSuppressed(unmapFailure) ?: run { failure = unmapFailure }
                }
        }
        if (!producerMapped && !consumerMapped && !arenaClosed) {
            dev.mazewall.platform.fd.FailureBoundary
                .captureThrowable {
                    arena.close()
                    arenaClosed = true
                }?.let { arenaFailure ->
                    failure?.addSuppressed(arenaFailure) ?: run { failure = arenaFailure }
                }
        }
        failure?.let { throw it }
    }

    private fun mapBoth(fd: Int): Pair<NativeMapping, NativeMapping> {
        val consumer = NativeMapping.map(native, fd, pageSize, METADATA_MAPPING_PROTECTION, 0)
        return try {
            consumer to NativeMapping.map(native, fd, producerMappingSize, DATA_MAPPING_PROTECTION, pageSize)
        } catch (mappingFailure: Throwable) {
            dev.mazewall.platform.fd.FailureBoundary
                .captureThrowable { consumer.close() }
                ?.let(mappingFailure::addSuppressed)
            dev.mazewall.platform.fd.FailureBoundary
                .captureThrowable {
                    arena.close()
                    arenaClosed = true
                }?.let(mappingFailure::addSuppressed)
            throw mappingFailure
        }
    }

    internal companion object {
        private const val PROT_READ = 1
        private const val PROT_WRITE = 2
        private const val HEADER_SIZE = 8L
        internal const val BUSY_BIT = Int.MIN_VALUE
        internal const val DISCARD_BIT = 1 shl 30
        internal const val LENGTH_MASK = BUSY_BIT.inv() and DISCARD_BIT.inv()
        internal const val METADATA_MAPPING_PROTECTION = PROT_READ or PROT_WRITE
        internal const val DATA_MAPPING_PROTECTION = PROT_READ
        private val LONG_HANDLE = ValueLayout.JAVA_LONG.varHandle()
        private val INT_HANDLE = ValueLayout.JAVA_INT.varHandle()

        internal fun classify(lengthWord: Int): BpfRingBufferRecordKind =
            when {
            lengthWord and BUSY_BIT != 0 -> BpfRingBufferRecordKind.BUSY
            lengthWord and DISCARD_BIT != 0 -> BpfRingBufferRecordKind.DISCARDED
            else -> BpfRingBufferRecordKind.READY
        }

        internal fun alignedRecordSize(payloadSize: Int): Long = (payloadSize + HEADER_SIZE + 7) and -8L

        internal fun nextPosition(
            position: Long,
            payloadSize: Int,
        ): Long = position + alignedRecordSize(payloadSize)

        private val cachedLinuxPageSize: Long by lazy {
            Files.newBufferedReader(Path.of("/proc/self/smaps")).use { reader ->
                val line =
                    reader
                        .lineSequence()
                        .firstOrNull { it.startsWith("KernelPageSize:") }
                        ?: error("cannot determine Linux page size from /proc/self/smaps")
                line
                    .substringAfter(':')
                    .trim()
                    .substringBefore(' ')
                    .toLong() *
                    1024L
            }
        }

        private fun linuxPageSize(): Long = cachedLinuxPageSize
    }
}
