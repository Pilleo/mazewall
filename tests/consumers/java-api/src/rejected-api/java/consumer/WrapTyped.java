package consumer;

public final class WrapTyped {
    void probe(java.util.concurrent.ExecutorService raw) {
        dev.mazewall.enforcer.api.ContainedExecutors.INSTANCE.wrapTyped(raw, dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build());
    }
}
