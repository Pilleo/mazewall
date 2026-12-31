package consumer;

public final class WrapVararg {
    void probe(java.util.concurrent.ExecutorService raw) {
        dev.mazewall.enforcer.api.ContainedExecutors.INSTANCE.wrap(raw, new dev.mazewall.enforcer.api.Policy[] {dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build()});
    }
}
