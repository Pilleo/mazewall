package dev.mazewall.platform.lifecycle

/**
 * Semantic execution context attributed to Linux syscalls by the JVMTI-eBPF Stack Profiler
 * (`docs/architecture/profiler-jvmti-ebpf.md`).
 *
 * # UNTRUSTED ATTRIBUTION METADATA
 *
 * A [ContextId] is supplied by the observed process itself (via the Mazewall context marker).
 * A compromised tracee can forge arbitrary values at will. Context metadata MUST NOT be used
 * as an input to any enforcement decision; it feeds profiling, behavioral discovery,
 * observability and detection hints only. Enforcement remains the exclusive domain of
 * seccomp/Landlock and the USER_NOTIF supervisor machinery.
 *
 * Wire contract: exactly [WIRE_SIZE_BYTES] (4) bytes, big-endian, no varint, no nullable
 * representation. The value `0` is reserved as the fail-unknown sentinel ([UNKNOWN]): every
 * uncertain case — missing scope declaration, storage-create failure, dropped events,
 * pre-attach windows — must degrade to [UNKNOWN], never to a guessed neighbor value.
 */
@MazewallInternal
@JvmInline
public value class ContextId(
    public val value: UInt,
) {
    /**
     * `true` when this instance is the [UNKNOWN] sentinel.
     */
    public val isUnknown: Boolean get() = value == UNKNOWN.value

    /**
     * Encodes this context id into its fixed 4-byte big-endian wire form.
     */
    public fun encode(): ByteArray {
        val dst = ByteArray(WIRE_SIZE_BYTES)
        encodeInto(dst)
        return dst
    }

    /**
     * Encodes this context id in big-endian order into [dst] starting at [offset].
     *
     * @throws IllegalArgumentException when [dst] has fewer than [WIRE_SIZE_BYTES] bytes
     *   available from [offset].
     */
    public fun encodeInto(
        dst: ByteArray,
        offset: Int = 0,
    ) {
        require(offset >= 0 && dst.size - offset >= WIRE_SIZE_BYTES) {
            "buffer too small for ${WIRE_SIZE_BYTES}-byte context id: size=${dst.size}, offset=$offset"
        }

        val v = value.toInt()
        dst[offset] = (v ushr SHIFT_BYTE_3).toByte()
        dst[offset + OFFSET_BYTE_1] = ((v ushr SHIFT_BYTE_2) and BYTE_MASK).toByte()
        dst[offset + OFFSET_BYTE_2] = ((v ushr SHIFT_BYTE_1) and BYTE_MASK).toByte()
        dst[offset + OFFSET_BYTE_3] = (v and BYTE_MASK).toByte()
    }

    override fun toString(): String = "context($value)"

    @MazewallInternal
    public companion object {
        private const val BYTE_MASK = 0xFF
        private const val SHIFT_BYTE_1 = 8
        private const val SHIFT_BYTE_2 = 16
        private const val SHIFT_BYTE_3 = 24
        private const val OFFSET_BYTE_1 = 1
        private const val OFFSET_BYTE_2 = 2
        private const val OFFSET_BYTE_3 = 3

        /**
         * Fail-unknown sentinel. Never attribute a guessed context.
         */
        public val UNKNOWN: ContextId = ContextId(0u)

        /**
         * Fixed wire size of a serialized [ContextId].
         */
        public const val WIRE_SIZE_BYTES: Int = 4

        /**
         * Decodes a [ContextId] from its fixed big-endian wire form. Decoding four zero bytes
         * yields [UNKNOWN]; that is a valid, expected outcome of lossy or unattributed paths.
         *
         * @throws IllegalArgumentException when fewer than [WIRE_SIZE_BYTES] bytes are
         *   available in [src] from [offset].
         */
        public fun decodeFrom(
            src: ByteArray,
            offset: Int = 0,
        ): ContextId {
            require(offset >= 0 && src.size - offset >= WIRE_SIZE_BYTES) {
                "buffer too small for ${WIRE_SIZE_BYTES}-byte context id: size=${src.size}, offset=$offset"
            }

            val v = ((src[offset].toInt() and BYTE_MASK) shl SHIFT_BYTE_3) or
                ((src[offset + OFFSET_BYTE_1].toInt() and BYTE_MASK) shl SHIFT_BYTE_2) or
                ((src[offset + OFFSET_BYTE_2].toInt() and BYTE_MASK) shl SHIFT_BYTE_1) or
                (src[offset + OFFSET_BYTE_3].toInt() and BYTE_MASK)
            return ContextId(v.toUInt())
        }
    }
}
