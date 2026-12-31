package consumer;

public final class SingleFactory {
    void probe() {
        dev.mazewall.enforcer.api.ContainedExecutors.INSTANCE.newSingleThreadExecutor(dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build());
    }
}
