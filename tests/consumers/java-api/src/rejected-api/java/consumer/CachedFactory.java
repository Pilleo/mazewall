package consumer;

public final class CachedFactory {
    void probe() {
        dev.mazewall.enforcer.api.ContainedExecutors.INSTANCE.newCachedThreadPool(dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build());
    }
}
