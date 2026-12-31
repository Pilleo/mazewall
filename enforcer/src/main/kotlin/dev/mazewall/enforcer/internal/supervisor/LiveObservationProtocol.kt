package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.internal.LiveWriteOpenPolicy
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException

internal enum class LiveObservationKind {
    Observe,
    Authorize,
}

internal data class ParsedLiveOpen(
    val syscall: Syscall,
    val pathAddr: Long,
    val openFlags: Int,
    val openMode: Int = 0,
)

internal class LiveObservationRequest(
    val kind: LiveObservationKind,
    val sequence: Long,
    val notificationId: Long,
    val deadline: ConfinedDeadline,
    val tid: Int,
    val nr: Int,
    val arch: Int,
    args: LongArray,
) {
    private val capturedArgs: LongArray = args.copyOf()

    val args: LongArray get() = capturedArgs.copyOf()
}

internal sealed interface LiveAuthorizationVerdict {
    data object Deny : LiveAuthorizationVerdict

    data class AuthorizeRead(
        val purpose: HelperPurpose,
        val index: Int,
        val suffix: String,
        val openFlags: Int,
        val invocationId: Long,
        val publicationId: Long,
        val openMode: Int = 0,
    ) : LiveAuthorizationVerdict {
        init {
            require(invocationId > 0L && publicationId > 0L) { "Invalid Live publication token" }
            val encoded = try {
                suffix.encodeToByteArray(throwOnInvalidSequence = true)
            } catch (_: CharacterCodingException) {
                throw IllegalArgumentException("Invalid UTF-8 Live read suffix")
            }
            require(encoded.size in 1..LiveObservationProtocol.MAX_LIVE_SUFFIX_BYTES) { "Invalid Live read suffix length" }
            when (purpose) {
                HelperPurpose.Application -> {
                    require(LiveObservationProtocol.isAllowedOpenFlagsAnySupportedArch(openFlags) && openMode == 0) { "Invalid Live read open flags or mode" }
                    require(index == 0 && suffix.split('/').none { it.isEmpty() || it == "." || it == ".." || '\u0000' in it }) {
                        "Invalid Live application suffix"
                    }
                }
                HelperPurpose.RuntimeSupport -> {
                    require(LiveObservationProtocol.isAllowedOpenFlagsAnySupportedArch(openFlags) && openMode == 0) { "Invalid Live read open flags or mode" }
                    require(index in 1..LiveObservationProtocol.MAX_LIVE_RUNTIME_CAPABILITIES && suffix == ".") {
                        "Invalid Live support index or suffix"
                    }
                }
                HelperPurpose.ApplicationWrite -> {
                    require(LiveWriteOpenPolicy.isAllowedWriteOpenFlagsAnySupportedArch(openFlags)) { "Invalid Live write open flags" }
                    require((openMode and LiveWriteOpenPolicy.MAX_CREATE_MODE.inv()) == 0) { "Invalid Live write open mode" }
                    require(
                        index in 1..(LiveObservationProtocol.MAX_LIVE_RUNTIME_CAPABILITIES + 1) &&
                            suffix.split('/').none { it.isEmpty() || it == "." || it == ".." || '\u0000' in it },
                    ) {
                        "Invalid Live application write index or suffix"
                    }
                }
            }
        }
    }
}

internal sealed interface LiveAuthorizationHeader {
    data object Denied : LiveAuthorizationHeader

    data class Authorized(
        val purpose: HelperPurpose,
        val index: Int,
        val openFlags: Int,
        val suffixLength: Int,
        val invocationId: Long,
        val publicationId: Long,
        val openMode: Int = 0,
    ) : LiveAuthorizationHeader
}

/** Fixed Live-only correlation & authorization frame. Session authority is the authenticated socket owner. */
internal object LiveObservationProtocol {
    const val PREFIX_BYTES = 40
    const val REQUEST_BYTES = 104
    const val RESPONSE_BYTES = REQUEST_BYTES + Int.SIZE_BYTES
    const val REQUEST_OBSERVE = 1
    const val REQUEST_AUTHORIZE = 2
    const val AUTHORIZATION_HEADER_BYTES = REQUEST_BYTES + Int.SIZE_BYTES * 6 + Long.SIZE_BYTES * 2
    const val MAX_LIVE_SUFFIX_BYTES = 4095
    const val MAX_LIVE_RUNTIME_CAPABILITIES = 64

    fun liveAllowedOpenFlags(arch: Arch): Int {
        val archFlags = NativeConstants.openFlagsFor(arch)
        return NativeConstants.O_CLOEXEC or archFlags.largefile or archFlags.nofollow
    }

    fun isAllowedOpenFlagsAnySupportedArch(openFlags: Int): Boolean =
        (openFlags and liveAllowedOpenFlags(Arch.AMD64).inv()) == 0 ||
            (openFlags and liveAllowedOpenFlags(Arch.AARCH64).inv()) == 0

    val LIVE_ALLOWED_OPEN_FLAGS: Int = liveAllowedOpenFlags(Arch.current())

    private const val MAGIC = 0x4d574f42
    private const val VERSION = 1
    private const val DEADLINE_OFFSET = 32
    private const val TID_OFFSET = 40
    private const val ARG_COUNT = 6
    private const val SYSCALL_ARG_INDEX_2 = 2
    private const val SYSCALL_ARG_INDEX_3 = 3
    private const val HIGH_UINT_SHIFT = 32
    private const val OUTCOME_DENY = 0
    private const val OUTCOME_ALLOW = 1

    fun request(
        notification: SeccompNotification,
        sequence: Long,
        deadline: ConfinedDeadline,
    ): ByteArray = encodeRequest(REQUEST_OBSERVE, notification, sequence, deadline)

    fun authorizationRequest(
        notification: SeccompNotification,
        sequence: Long,
        deadline: ConfinedDeadline,
    ): ByteArray = encodeRequest(REQUEST_AUTHORIZE, notification, sequence, deadline)

    private fun encodeRequest(
        kind: Int,
        notification: SeccompNotification,
        sequence: Long,
        deadline: ConfinedDeadline,
    ): ByteArray =
        ByteBuffer
            .allocate(REQUEST_BYTES)
            .apply {
                putInt(MAGIC)
                putInt(VERSION)
                putInt(kind)
                putInt(REQUEST_BYTES)
                putLong(sequence)
                putLong(notification.id)
                putLong(deadline.nanos)
                putInt(notification.pid)
                putInt(notification.nr)
                putInt(notification.arch)
                putInt(0)
                notification.args.forEach(::putLong)
            }.array()

    fun matched(
        request: ByteArray,
        response: ByteArray,
    ): Boolean {
        require(response.size == RESPONSE_BYTES && response.copyOfRange(0, REQUEST_BYTES).contentEquals(request))
        return when (ByteBuffer.wrap(response).getInt(REQUEST_BYTES)) {
            OUTCOME_DENY -> false
            OUTCOME_ALLOW -> true
            else -> throw IllegalArgumentException("Unknown Live observation outcome")
        }
    }

    fun deadline(prefix: ByteArray): ConfinedDeadline {
        require(prefix.size == PREFIX_BYTES)
        return ConfinedDeadline(ByteBuffer.wrap(prefix).getLong(DEADLINE_OFFSET))
    }

    fun validate(
        request: ByteArray,
        previous: Long,
    ): Long {
        val parsed = parseRequest(request, previous)
        require(parsed.kind == LiveObservationKind.Observe) { "Invalid Live observation kind" }
        return parsed.sequence
    }

    fun parseRequest(
        request: ByteArray,
        previous: Long,
    ): LiveObservationRequest {
        require(request.size == REQUEST_BYTES)
        val bytes = ByteBuffer.wrap(request)
        require(bytes.int == MAGIC && bytes.int == VERSION) { "Invalid Live observation header" }
        val kind = when (bytes.int) {
            REQUEST_OBSERVE -> LiveObservationKind.Observe
            REQUEST_AUTHORIZE -> LiveObservationKind.Authorize
            else -> throw IllegalArgumentException("Invalid Live observation kind or length")
        }
        require(bytes.int == REQUEST_BYTES) {
            "Invalid Live observation kind or length"
        }
        val sequence = bytes.long
        require(sequence > 0 && sequence > previous) { "Invalid Live observation sequence" }
        val notificationId = bytes.long
        val deadlineNanos = bytes.long
        val tid = bytes.int
        require(deadlineNanos > 0 && tid > 0) { "Invalid Live observation deadline or TID" }
        val nr = bytes.int
        val arch = bytes.int
        require(bytes.int == 0) { "Invalid Live observation reserved field" }
        val args = LongArray(ARG_COUNT) { bytes.long }
        return LiveObservationRequest(kind, sequence, notificationId, ConfinedDeadline(deadlineNanos), tid, nr, arch, args)
    }

    fun tid(request: ByteArray): Int = ByteBuffer.wrap(request).getInt(TID_OFFSET)

    fun response(
        request: ByteArray,
        matched: Boolean,
    ): ByteArray =
        ByteBuffer
            .allocate(RESPONSE_BYTES)
            .put(request)
            .putInt(if (matched) OUTCOME_ALLOW else OUTCOME_DENY)
            .array()

    fun parseLiveOpen(
        arch: Int,
        nr: Int,
        args: LongArray,
    ): ParsedLiveOpen? {
        val decodedArch = decodeLiveArch(arch)
        val syscall = if (decodedArch != null && args.size == ARG_COUNT) Syscall.fromNumber(decodedArch, nr) else null
        return if (decodedArch == null || syscall == null) {
            null
        } else {
            val parsed = extractLiveOpenArgs(syscall, args)
            if (parsed != null && isValidLiveOpen(parsed, decodedArch)) {
                val flagsInt = parsed.rawFlags.toInt()
                val effMode = LiveWriteOpenPolicy.effectiveOpenMode(flagsInt, parsed.rawMode, decodedArch)
                ParsedLiveOpen(syscall, parsed.pathAddr, flagsInt, effMode.toInt())
            } else {
                null
            }
        }
    }

    private fun decodeLiveArch(arch: Int): Arch? =
        when (arch) {
            Arch.AUDIT_ARCH_X86_64 -> Arch.AMD64
            Arch.AUDIT_ARCH_AARCH64 -> Arch.AARCH64
            else -> null
        }

    private fun extractLiveOpenArgs(
        syscall: Syscall,
        args: LongArray,
    ): LiveOpenArgs? {
        val atFdcwdUnsigned = NativeConstants.AT_FDCWD.toLong() and 0xffff_ffffL
        return when (syscall) {
            Syscall.OPEN -> LiveOpenArgs(dirfdOk = true, pathAddr = args[0], rawFlags = args[1], rawMode = args[SYSCALL_ARG_INDEX_2])
            Syscall.OPENAT -> LiveOpenArgs(
                dirfdOk = args[0] == NativeConstants.AT_FDCWD.toLong() || args[0] == atFdcwdUnsigned,
                pathAddr = args[1],
                rawFlags = args[SYSCALL_ARG_INDEX_2],
                rawMode = args[SYSCALL_ARG_INDEX_3],
            )
            else -> null
        }
    }

    private fun isValidLiveOpen(
        parsed: LiveOpenArgs,
        arch: Arch,
    ): Boolean {
        if (!parsed.dirfdOk || parsed.pathAddr == 0L || (parsed.rawFlags ushr HIGH_UINT_SHIFT) != 0L) return false
        val flagsInt = parsed.rawFlags.toInt()
        val hasCreate = (flagsInt and NativeConstants.O_CREAT) != 0
        val modeOk = if (hasCreate) {
            (parsed.rawMode ushr HIGH_UINT_SHIFT) == 0L &&
                (parsed.rawMode.toInt() and LiveWriteOpenPolicy.MAX_CREATE_MODE.inv()) == 0
        } else {
            parsed.rawMode == 0L
        }
        return modeOk && (
            LiveWriteOpenPolicy.isAllowedReadOpenFlags(flagsInt, arch) ||
                LiveWriteOpenPolicy.isAllowedWriteOpenFlags(flagsInt, arch)
            )
    }

    private class LiveOpenArgs(
        val dirfdOk: Boolean,
        val pathAddr: Long,
        val rawFlags: Long,
        val rawMode: Long,
    )

    fun expectedOpenFlags(notification: SeccompNotification): Int? = parseLiveOpen(notification.arch, notification.nr, notification.args)?.openFlags

    fun authorizationResponse(
        request: ByteArray,
        verdict: LiveAuthorizationVerdict,
    ): ByteArray =
        when (verdict) {
            LiveAuthorizationVerdict.Deny ->
                ByteBuffer
                    .allocate(AUTHORIZATION_HEADER_BYTES)
                    .put(request)
                    .putInt(OUTCOME_DENY)
                    .putInt(0)
                    .putInt(0)
                    .putInt(0)
                    .putInt(0)
                    .putInt(0)
                    .putLong(0L)
                    .putLong(0L)
                    .array()
            is LiveAuthorizationVerdict.AuthorizeRead -> {
                val suffixBytes = verdict.suffix.encodeToByteArray(throwOnInvalidSequence = true)
                ByteBuffer
                    .allocate(AUTHORIZATION_HEADER_BYTES + suffixBytes.size)
                    .put(request)
                    .putInt(OUTCOME_ALLOW)
                    .putInt(verdict.purpose.wire)
                    .putInt(verdict.index)
                    .putInt(verdict.openFlags)
                    .putInt(verdict.openMode)
                    .putInt(suffixBytes.size)
                    .putLong(verdict.invocationId)
                    .putLong(verdict.publicationId)
                    .put(suffixBytes)
                    .array()
            }
        }

    fun parseAuthorizationHeader(
        request: ByteArray,
        header: ByteArray,
        expectedOpenFlags: Int,
    ): LiveAuthorizationHeader {
        require(request.size == REQUEST_BYTES && header.size == AUTHORIZATION_HEADER_BYTES)
        require(header.copyOfRange(0, REQUEST_BYTES).contentEquals(request)) { "Mismatched Live authorization request" }
        val buffer = ByteBuffer.wrap(header, REQUEST_BYTES, AUTHORIZATION_HEADER_BYTES - REQUEST_BYTES)
        return when (buffer.int) {
            OUTCOME_DENY -> parseDeniedHeader(buffer)
            OUTCOME_ALLOW -> parseAuthorizedHeader(buffer, expectedOpenFlags)
            else -> throw IllegalArgumentException("Unknown Live authorization outcome")
        }
    }

    private fun parseDeniedHeader(buffer: ByteBuffer): LiveAuthorizationHeader.Denied {
        val purposeWire = buffer.int
        val index = buffer.int
        val openFlags = buffer.int
        val openMode = buffer.int
        val suffixLength = buffer.int
        val invocationId = buffer.long
        val publicationId = buffer.long
        require(
            purposeWire == 0 &&
                index == 0 &&
                openFlags == 0 &&
                openMode == 0 &&
                suffixLength == 0 &&
                invocationId == 0L &&
                publicationId == 0L,
        ) { "Malformed Live denial header" }
        return LiveAuthorizationHeader.Denied
    }

    private fun parseAuthorizedHeader(
        buffer: ByteBuffer,
        expectedOpenFlags: Int,
    ): LiveAuthorizationHeader.Authorized {
        val purposeWire = buffer.int
        val index = buffer.int
        val openFlags = buffer.int
        val openMode = buffer.int
        val suffixLength = buffer.int
        val invocationId = buffer.long
        val publicationId = buffer.long
        val purpose = requireNotNull(HelperPurpose.entries.find { it.wire == purposeWire }) { "Unknown Live purpose" }
        val flagsValid = when (purpose) {
            HelperPurpose.Application, HelperPurpose.RuntimeSupport ->
                isAllowedOpenFlagsAnySupportedArch(openFlags) && openMode == 0
            HelperPurpose.ApplicationWrite ->
                LiveWriteOpenPolicy.isAllowedWriteOpenFlagsAnySupportedArch(openFlags) &&
                    (openMode and LiveWriteOpenPolicy.MAX_CREATE_MODE.inv()) == 0
        }
        require(
            openFlags == expectedOpenFlags &&
                flagsValid &&
                suffixLength in 1..MAX_LIVE_SUFFIX_BYTES &&
                invocationId > 0L &&
                publicationId > 0L,
        ) { "Invalid Live authorization header" }
        val validIndex = when (purpose) {
            HelperPurpose.Application -> index == 0
            HelperPurpose.RuntimeSupport -> index in 1..MAX_LIVE_RUNTIME_CAPABILITIES
            HelperPurpose.ApplicationWrite -> index in 1..(MAX_LIVE_RUNTIME_CAPABILITIES + 1)
        }
        require(validIndex) { "Invalid Live authorization resource index" }
        return LiveAuthorizationHeader.Authorized(
            purpose = purpose,
            index = index,
            openFlags = openFlags,
            suffixLength = suffixLength,
            invocationId = invocationId,
            publicationId = publicationId,
            openMode = openMode,
        )
    }

    fun parseAuthorizationVerdict(
        header: LiveAuthorizationHeader.Authorized,
        suffixBytes: ByteArray,
    ): LiveAuthorizationVerdict.AuthorizeRead {
        require(suffixBytes.size == header.suffixLength)
        val suffix = try {
            suffixBytes.decodeToString(throwOnInvalidSequence = true)
        } catch (_: CharacterCodingException) {
            throw IllegalArgumentException("Malformed UTF-8 Live authorization suffix")
        }
        return LiveAuthorizationVerdict.AuthorizeRead(
            header.purpose,
            header.index,
            suffix,
            header.openFlags,
            header.invocationId,
            header.publicationId,
            header.openMode,
        )
    }
}
