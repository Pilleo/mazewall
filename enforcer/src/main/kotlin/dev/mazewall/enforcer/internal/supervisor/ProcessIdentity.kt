package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.process.ProcStatParser
import dev.mazewall.platform.process.ProcStatResult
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
    ): ProcessIdentity? =
        when (val result = ProcStatParser.parse(stat)) {
            is ProcStatResult.Parsed ->
                if (result.pid == pid.value) ProcessIdentity(pid, result.startTimeTicks) else null
            ProcStatResult.Unavailable, ProcStatResult.Malformed -> null
        }
}
