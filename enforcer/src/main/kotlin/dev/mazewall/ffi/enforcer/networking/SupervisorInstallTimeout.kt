package dev.mazewall.ffi.enforcer.networking

/** Parses the bounded timeout property shared by supervisor installation handshakes and channels. */
internal object SupervisorInstallTimeout {
    const val PROPERTY: String = "mazewall.supervisor.installTimeoutMillis"
    const val DEFAULT_MILLIS: Long = 30_000L
    const val MAX_MILLIS: Long = 30_000L

    fun parse(raw: String?): Long {
        if (raw == null) return DEFAULT_MILLIS
        val parsed = requireNotNull(raw.toLongOrNull()) { "$PROPERTY must be in 1..$MAX_MILLIS" }
        return requireNotNull(parsed.takeIf { it in 1..MAX_MILLIS }) {
            "$PROPERTY must be in 1..$MAX_MILLIS"
        }
    }

    fun configuredMillis(): Long = parse(System.getProperty(PROPERTY))
}
