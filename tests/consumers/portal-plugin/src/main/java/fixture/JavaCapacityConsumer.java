package fixture;

import dev.mazewall.portal.PortalCapacityBudget;
import dev.mazewall.portal.PortalCapacityPlan;
import dev.mazewall.portal.PortalRuntime;
import dev.mazewall.portal.PortalRuntimeConfig;
import dev.mazewall.portal.PortalRuntimeOptions;
import dev.mazewall.portal.PortalWorkerProfile;

public final class JavaCapacityConsumer {
    public static PortalCapacityPlan capacity(PortalRuntimeConfig config) {
        return config.capacityPlan();
    }

    public static PortalRuntime open(PortalRuntimeConfig config) {
        return PortalRuntime.open(
                config,
                PortalRuntimeOptions.builder()
                        .capacityBudget(new PortalCapacityBudget(3, null))
                        .build());
    }

    public static PortalWorkerProfile legacyProfile() {
        return PortalWorkerProfile.defaults();
    }

    public static PortalWorkerProfile taskLimitedProfile() {
        return PortalWorkerProfile.builder().maxTasks(32).build();
    }

    private JavaCapacityConsumer() {}
}
