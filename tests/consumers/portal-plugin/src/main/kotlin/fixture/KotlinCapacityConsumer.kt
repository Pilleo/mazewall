package fixture

import dev.mazewall.portal.PortalCapacityBudget
import dev.mazewall.portal.PortalCapacityPlan
import dev.mazewall.portal.PortalRuntime
import dev.mazewall.portal.PortalRuntimeConfig
import dev.mazewall.portal.PortalRuntimeOptions
import dev.mazewall.portal.PortalWorkerProfile

fun capacity(config: PortalRuntimeConfig): PortalCapacityPlan = config.capacityPlan()

fun open(config: PortalRuntimeConfig): PortalRuntime =
    PortalRuntime.open(config, PortalRuntimeOptions(capacityBudget = PortalCapacityBudget(maxWorkerProcesses = 3)))

fun legacyProfile(): PortalWorkerProfile = PortalWorkerProfile().copy()

fun taskLimitedProfile(): PortalWorkerProfile = PortalWorkerProfile(maxTasks = 32).copy(maxTasks = 64)
