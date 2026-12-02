package fixture;

import io.mazewall.portal.PortalCapacityBudget;
import io.mazewall.portal.PortalCapacityPlan;
import io.mazewall.portal.PortalRuntime;
import io.mazewall.portal.PortalRuntimeConfig;
import io.mazewall.portal.PortalWorkerProfile;

public final class JavaCapacityConsumer {
    public static PortalCapacityPlan capacity(PortalRuntimeConfig config) {
        return config.capacityPlan();
    }

    public static PortalRuntime open(PortalRuntimeConfig config) {
        return PortalRuntime.open(config, new PortalCapacityBudget(3, null));
    }

    public static PortalWorkerProfile legacyProfile() {
        return new PortalWorkerProfile(null, null, null).copy(null, null, null);
    }

    public static PortalWorkerProfile taskLimitedProfile() {
        return new PortalWorkerProfile(null, null, null, 32).copy(null, null, null, 32);
    }

    private JavaCapacityConsumer() {}
}
