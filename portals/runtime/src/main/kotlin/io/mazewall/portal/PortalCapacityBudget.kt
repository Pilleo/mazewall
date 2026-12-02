package io.mazewall.portal

/** Optional admission bounds for all configured worker groups in one [PortalRuntime]. */
public data class PortalCapacityBudget
    @JvmOverloads
    constructor(
        public val maxWorkerProcesses: Int,
        public val maxConfiguredWorkerMemoryBytes: Long? = null,
    ) {
        init {
            require(maxWorkerProcesses > 0) { "Portal worker process budget must be positive" }
            require(maxConfiguredWorkerMemoryBytes == null || maxConfiguredWorkerMemoryBytes > 0) {
                "Portal configured worker memory budget must be positive"
            }
        }

        internal fun check(plan: PortalCapacityPlan) {
            require(plan.totalWorkerProcesses <= maxWorkerProcesses) {
                "Portal requires ${plan.totalWorkerProcesses} worker processes across ${plan.groups.map { it.isolationGroup }} " +
                    "and exceeds the budget of $maxWorkerProcesses processes"
            }
            val memoryBudget = maxConfiguredWorkerMemoryBytes ?: return
            when (val memory = plan.configuredWorkerMemory) {
                is PortalWorkerMemoryTotal.Limited -> require(memory.bytes <= memoryBudget) {
                    "Portal configured worker memory of ${memory.bytes} bytes across ${plan.groups.map { it.isolationGroup }} " +
                        "exceeds the budget of $memoryBudget bytes"
                }

                is PortalWorkerMemoryTotal.Unbounded -> throw IllegalArgumentException(
                    "Portal memory budget of $memoryBudget bytes requires cgroup memory limits for groups ${memory.groups}",
                )
            }
        }
    }
