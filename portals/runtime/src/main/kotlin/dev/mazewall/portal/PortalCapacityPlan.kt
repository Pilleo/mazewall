package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalServiceRegistry

/** Configured cgroup memory ceilings for all worker processes in a runtime. */
public sealed interface PortalWorkerMemoryTotal {
    public class Limited internal constructor(
        public val bytes: Long,
    ) : PortalWorkerMemoryTotal

    public class Unbounded internal constructor(
        groups: List<String>,
    ) : PortalWorkerMemoryTotal {
        public val groups: List<String> = java.util.List.copyOf(groups)
    }
}

/** Immutable capacity of all configured isolation groups, including those started lazily. */
public class PortalCapacityPlan private constructor(
    groups: List<Group>,
    public val totalWorkerProcesses: Long,
    public val configuredWorkerMemory: PortalWorkerMemoryTotal,
) {
    public val groups: List<Group> = java.util.List.copyOf(groups)

    public class Group internal constructor(
        public val isolationGroup: String,
        public val instanceMode: PortalInstanceMode,
        public val policyProfile: String,
        public val workerProcesses: Int,
        public val memoryMaxBytesPerWorker: Long?,
    )

    internal companion object {
        fun from(config: PortalRuntimeConfig): PortalCapacityPlan {
            val manifests = PortalServiceRegistry(config.manifests).all()
            val groups = manifests.groupBy { it.isolationGroup }.toSortedMap().map { (group, members) ->
                val manifest = members.first()
                Group(group, manifest.instanceMode, manifest.policyProfile, config.workerProcesses(manifest), config.profile(manifest).memoryMaxBytes)
            }
            return fromGroups(groups)
        }

        fun singleGroup(
            isolationGroup: String,
            instanceMode: PortalInstanceMode,
            policyProfile: String,
            workerProcesses: Int,
            memoryMaxBytesPerWorker: Long?,
        ): PortalCapacityPlan =
            fromGroups(
                listOf(
                    Group(
                        isolationGroup = isolationGroup,
                        instanceMode = instanceMode,
                        policyProfile = policyProfile,
                        workerProcesses = workerProcesses,
                        memoryMaxBytesPerWorker = memoryMaxBytesPerWorker,
                    ),
                ),
            )

        private fun fromGroups(groups: List<Group>): PortalCapacityPlan {
            var processes = 0L
            var configuredBytes = 0L
            val unbounded = mutableListOf<String>()
            for (group in groups) {
                val workers = group.workerProcesses.toLong()
                val perWorker = group.memoryMaxBytesPerWorker
                try {
                    processes = Math.addExact(processes, workers)
                    if (perWorker == null) {
                        unbounded.add(group.isolationGroup)
                    } else {
                        configuredBytes = Math.addExact(configuredBytes, Math.multiplyExact(workers, perWorker))
                    }
                } catch (overflow: ArithmeticException) {
                    throw IllegalArgumentException("Portal configured capacity overflow in group ${group.isolationGroup}", overflow)
                }
            }
            val memory = if (unbounded.isEmpty()) PortalWorkerMemoryTotal.Limited(configuredBytes) else PortalWorkerMemoryTotal.Unbounded(unbounded)
            return PortalCapacityPlan(groups, processes, memory)
        }
    }
}
