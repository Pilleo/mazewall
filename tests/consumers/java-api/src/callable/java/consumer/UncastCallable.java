package consumer;

import dev.mazewall.enforcer.api.execution.ManagedRuntime;
import dev.mazewall.enforcer.api.execution.InProcessDomain;

public final class UncastCallable {
    public static String invoke(ManagedRuntime runtime, InProcessDomain domain) {
        return domain.call(() -> "contained");
    }
}
