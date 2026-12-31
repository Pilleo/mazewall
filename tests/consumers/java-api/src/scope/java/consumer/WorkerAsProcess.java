package consumer;

import dev.mazewall.enforcer.api.Policy;
import dev.mazewall.enforcer.api.PolicyScope;
import dev.mazewall.enforcer.api.PolicyState;
import dev.mazewall.enforcer.api.WorkerPolicyBuilder;

public final class WorkerAsProcess {
    public static Policy<PolicyScope.ProcessWideSafe, PolicyState.Uncompiled> configure() {
        return WorkerPolicyBuilder.denyList().allowFsRead("/input").build();
    }
}
