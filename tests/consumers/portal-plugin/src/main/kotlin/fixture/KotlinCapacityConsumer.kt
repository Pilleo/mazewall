package fixture

import io.mazewall.portal.PortalCapacityBudget
import io.mazewall.portal.PortalCapacityPlan
import io.mazewall.portal.PortalRuntime
import io.mazewall.portal.PortalRuntimeConfig
import io.mazewall.portal.PortalRuntimeOptions
import io.mazewall.portal.PortalWorkerProfile

fun capacity(config: PortalRuntimeConfig): PortalCapacityPlan = config.capacityPlan()

fun open(config: PortalRuntimeConfig): PortalRuntime =
    PortalRuntime.open(config, PortalRuntimeOptions(capacityBudget = PortalCapacityBudget(maxWorkerProcesses = 3)))

fun legacyProfile(): PortalWorkerProfile = PortalWorkerProfile().copy()

fun taskLimitedProfile(): PortalWorkerProfile = PortalWorkerProfile(maxTasks = 32).copy(maxTasks = 64)
