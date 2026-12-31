package consumer;

import dev.mazewall.enforcer.api.ProcessPolicyBuilder;

public final class ProcessFilesystem {
    public static void configure() {
        ProcessPolicyBuilder.denyList().allowFsRead("/input");
    }
}
