package consumer;

public final class FixedFactory {
    void probe() {
        dev.mazewall.enforcer.api.ContainedExecutors.INSTANCE.newFixedThreadPool(2, dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build());
    }
}
