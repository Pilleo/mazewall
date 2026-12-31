package dev.mazewall.profiler.strace

import dev.mazewall.profiler.api.TraceableWorkload

/**
 * Subprocess entry point for the `StraceProfiler`.
 * It receives the target workload class name as the first argument,
 * instantiates it via reflection using a no-arg constructor, and executes it.
 */
internal object StraceWorkloadRunner {
    @JvmStatic
    fun main(args: Array<String>) {
        val className = requireNotNull(args.getOrNull(0)) { "Missing workload class name" }
        val clazz = Class.forName(className)
        require(TraceableWorkload::class.java.isAssignableFrom(clazz)) {
            "Class $className does not implement TraceableWorkload"
        }
        val workload = clazz.getDeclaredConstructor().newInstance() as TraceableWorkload
        workload.run()
    }
}
