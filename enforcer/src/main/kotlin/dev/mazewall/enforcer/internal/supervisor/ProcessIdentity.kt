package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.platform.lifecycle.Pid
import java.io.File
import java.io.IOException

/** A PID is reusable; Linux start-time ticks identify its particular process lifetime. */
internal data class ProcessIdentity(
    val pid: Pid,
    val startTimeTicks: Long,
)

internal fun interface ProcessIdentityResolver {
    fun resolve(pid: Pid): ProcessIdentity?
}

internal class ProcProcessIdentityResolver(
    private val readStat: (Pid) -> String = { File("/proc/${it.value}/stat").readText() },
) : ProcessIdentityResolver {
    override fun resolve(pid: Pid): ProcessIdentity? {
        if (pid.value <= 0) return null
        return try {
            parse(pid, readStat(pid))
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }
    }

    private fun parse(
        pid: Pid,
        stat: String,
    ): ProcessIdentity? {
        val open = stat.indexOf('(')
        val close = stat.lastIndexOf(')')
        if (open < 1 || close <= open || stat.substring(0, open).trim().toIntOrNull() != pid.value) return null
        // comm (field 2) can contain spaces and parentheses. Field 22 is index 19 after comm.
        val fields = stat.substring(close + 1).trim().split(Regex("\\s+"))
        val startTime = fields.getOrNull(19)?.toLongOrNull()?.takeIf { it >= 0 } ?: return null
        return ProcessIdentity(pid, startTime)
    }
}
