package consumer;

public final class WrapScoping {
    void probe(java.util.concurrent.ExecutorService raw, dev.mazewall.enforcer.api.StacktraceScopingPolicy scoping) {
        dev.mazewall.enforcer.api.ContainedExecutors.INSTANCE.wrap(raw, dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build(), scoping);
    }
}
