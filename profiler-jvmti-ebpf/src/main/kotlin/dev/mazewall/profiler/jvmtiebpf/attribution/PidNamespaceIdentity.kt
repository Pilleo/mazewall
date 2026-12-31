package dev.mazewall.profiler.jvmtiebpf.attribution

/** Kernel `(st_dev, st_ino)` identity of a non-initial PID namespace (`stat /proc/self/ns/pid`). */
internal data class PidNamespaceIdentity(
    val dev: Long,
    val ino: Long,
) {
    init {
        require(dev >= 0L) { "PID namespace st_dev must be non-negative: $dev" }
        require(ino > 0L) { "PID namespace st_ino must be positive: $ino" }
    }
}
