package fixture;

import io.mazewall.portal.PortalCapacityBudget;
import io.mazewall.portal.PortalCapacityPlan;
import io.mazewall.portal.PortalRuntime;
import io.mazewall.portal.PortalRuntimeConfig;
import io.mazewall.portal.PortalRuntimeOptions;
import io.mazewall.portal.PortalWorkerProfile;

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
