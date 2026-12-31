package dev.mazewall.profiler.jvmtiebpf.daemon

import dev.mazewall.profiler.jvmtiebpf.attribution.TierEEmissionMode

/** Version of the line-oriented control contract represented by golden fixtures. */
internal const val TIER_E_CONTROL_PROTOCOL_VERSION: Int = 1

/** Line commands accepted on the control socket (WP-04 wire contract). */
internal sealed interface ControlCommand {
    public data class Attach(
        public val pid: Int,
        public val mode: AttachMode,
        public val markerPath: String,
        public val markerOffset: Long,
        public val sessionTag: Int,
        public val emissionMode: TierEEmissionMode = TierEEmissionMode.FULL_STREAM,
    ) : ControlCommand

    public data object Detach : ControlCommand

    public data object Status : ControlCommand

    public data object Shutdown : ControlCommand

    /** A syntactically valid command line whose operation token is unsupported. */
    public data class Unknown(
        public val token: String,
    ) : ControlCommand
}

internal enum class AttachMode { AUTO, UPROBE, USDT }

/** Single-line replies; `ok` mirrors the OK/ERR prefix contract. */
internal data class ControlReply(
    public val ok: Boolean,
    public val text: String,
) {
    public fun render(): String = "${if (ok) "OK" else "ERR"} $text\n"

    public companion object {
        public fun ok(text: String = ""): ControlReply = ControlReply(true, text)

        public fun err(text: String = ""): ControlReply = ControlReply(false, text)
    }
}

private val USAGE_ERR =
    "USAGE: ATTACH <pid> <auto|uprobe|usdt> <agent.so> <marker-offset> <session-tag-hex> [full-stream|unique-stack-syscall] | DETACH | STATUS | SHUTDOWN"

/** A reply required before an unrecognized command reaches daemon execution. */
internal fun ControlCommand.rejectionReply(): ControlReply? =
    when (this) {
        is ControlCommand.Attach,
        ControlCommand.Detach,
        ControlCommand.Status,
        ControlCommand.Shutdown,
        -> null

        is ControlCommand.Unknown -> ControlReply.err(USAGE_ERR)
    }

internal fun parseControlCommand(line: String): Either<ControlCommand, ControlReply> {
    val tokens = line.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
    if (tokens.isEmpty()) return Either.Right(ControlReply.err("EMPTY_COMMAND"))
    return when (tokens[0].uppercase()) {
        "ATTACH" -> {
            if (tokens.size !in 6..7) return Either.Right(ControlReply.err(USAGE_ERR))
            val pid = tokens[1].toIntOrNull()
            if (pid == null || pid <= 0) return Either.Right(ControlReply.err("BAD_PID"))
            val mode = when (tokens[2].lowercase()) {
                "auto" -> AttachMode.AUTO
                "uprobe" -> AttachMode.UPROBE
                "usdt" -> AttachMode.USDT
                else -> return Either.Right(ControlReply.err("BAD_MODE"))
            }
            val offset = tokens[4].removePrefix("0x").toLongOrNull(16)
                ?: return Either.Right(ControlReply.err("BAD_MARKER_OFFSET"))
            if (offset < 0) return Either.Right(ControlReply.err("BAD_MARKER_OFFSET"))
            val sessionTag = tokens[5].removePrefix("0x").toIntOrNull(16)
                ?: return Either.Right(ControlReply.err("BAD_SESSION_TAG"))
            if (sessionTag <= 0) return Either.Right(ControlReply.err("BAD_SESSION_TAG"))
            val emissionMode = when (tokens.getOrNull(6) ?: "full-stream") {
                "full-stream" -> TierEEmissionMode.FULL_STREAM
                "unique-stack-syscall" -> TierEEmissionMode.UNIQUE_STACK_SYSCALL
                else -> return Either.Right(ControlReply.err("BAD_EMISSION_MODE"))
            }
            Either.Left(ControlCommand.Attach(pid, mode, tokens[3], offset, sessionTag, emissionMode))
        }
        "DETACH" -> if (tokens.size == 1) {
            Either.Left(ControlCommand.Detach)
        } else {
            Either.Right(ControlReply.err(USAGE_ERR))
        }
        "STATUS" -> if (tokens.size == 1) {
            Either.Left(ControlCommand.Status)
        } else {
            Either.Right(ControlReply.err(USAGE_ERR))
        }
        "SHUTDOWN" -> if (tokens.size == 1) {
            Either.Left(ControlCommand.Shutdown)
        } else {
            Either.Right(ControlReply.err(USAGE_ERR))
        }
        else -> Either.Left(ControlCommand.Unknown(tokens[0]))
    }
}

/** Minimal right/left to keep the parser dependency-free. */
internal sealed interface Either<L, R> {
    public data class Left<L, R>(
        public val value: L,
    ) : Either<L, R>

    public data class Right<L, R>(
        public val value: R,
    ) : Either<L, R>
}
