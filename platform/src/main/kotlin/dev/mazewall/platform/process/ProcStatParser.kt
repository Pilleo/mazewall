package dev.mazewall.platform.process

import dev.mazewall.platform.lifecycle.MazewallInternal

/** Closed parse outcome for a Linux `/proc/<pid>/stat` single-line record. */
@MazewallInternal
public sealed interface ProcStatResult {
    @MazewallInternal
    public data class Parsed(
        public val pid: Int,
        public val comm: String,
        public val state: Char,
        public val ppid: Int,
        public val startTimeTicks: Long,
    ) : ProcStatResult

    @MazewallInternal
    public data object Unavailable : ProcStatResult

    @MazewallInternal
    public data object Malformed : ProcStatResult
}

/**
 * Pure parser for Linux `/proc/<pid>/stat` records.
 *
 * Handles arbitrary `comm` names containing whitespace and nested `)` characters by locating
 * the first `(` and the last `)`, filters empty trailing/intermediate whitespace tokens, and
 * enforces `startTimeTicks >= 0`.
 */
@MazewallInternal
public object ProcStatParser {
    // Index within the whitespace-split tail AFTER ") ":
    // 0: state, 1: ppid, ..., 19: starttime (field 22 overall; 0-indexed field 21).
    private const val STATE_INDEX = 0
    private const val PPID_INDEX = 1
    private const val START_TIME_INDEX = 19
    private const val MIN_TAIL_TOKENS = START_TIME_INDEX + 1

    public fun parse(raw: String?): ProcStatResult {
        if (raw.isNullOrBlank()) return ProcStatResult.Unavailable
        val line = raw.trimEnd('\r', '\n')
        val openParen = line.indexOf('(')
        val closeParen = line.lastIndexOf(')')
        return if (openParen <= 0 || closeParen <= openParen) {
            ProcStatResult.Malformed
        } else {
            parseComponents(line, openParen, closeParen)
        }
    }

    private fun parseComponents(
        line: String,
        openParen: Int,
        closeParen: Int,
    ): ProcStatResult {
        val pid = line.substring(0, openParen).trim().toIntOrNull()
        val comm = line.substring(openParen + 1, closeParen)
        val tail = line.substring(closeParen + 1).trim()
        val tokens = if (tail.isEmpty()) emptyList() else tail.split(Regex("\\s+")).filter { it.isNotEmpty() }
        val stateToken = tokens.getOrNull(STATE_INDEX)
        val ppid = tokens.getOrNull(PPID_INDEX)?.toIntOrNull()
        val startTimeTicks = tokens.getOrNull(START_TIME_INDEX)?.toLongOrNull()
        val headerValid = pid != null && pid >= 0 && tokens.size >= MIN_TAIL_TOKENS
        val fieldsValid = stateToken?.length == 1 && ppid != null && startTimeTicks != null && startTimeTicks >= 0L
        return if (!headerValid || !fieldsValid) {
            ProcStatResult.Malformed
        } else {
            ProcStatResult.Parsed(
                pid = pid,
                comm = comm,
                state = stateToken[0],
                ppid = ppid,
                startTimeTicks = startTimeTicks,
            )
        }
    }
}
