package dev.mazewall.profiler.internal.engine

internal const val PROTOCOL_ACK_BYTE = 0xAC.toByte()
internal const val SHUTDOWN_COMMAND_BYTE = 0x53.toByte() // 'S'
internal const val PASS_THROUGH_COMMAND_BYTE = 0x54.toByte() // 'T'
internal const val ACK_BUF_SIZE = 4L

/**
 * Sentinel string printed by the daemon to stdout when it is ready to accept connections.
 * Used by [dev.mazewall.profiler.internal.ProfilerDaemonManager] to synchronize startup.
 */
internal const val DAEMON_READY_SENTINEL = "MAZEWALL_DAEMON_READY"
