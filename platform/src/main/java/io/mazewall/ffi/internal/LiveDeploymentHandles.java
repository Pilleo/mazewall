package io.mazewall.ffi.internal;

final class LiveDeploymentHandles {
    private LiveDeploymentHandles() {}

    static LiveDeploymentHandle of(LiveStackBootstrap.LiveDeploymentIdentity identity) {
        return new LiveDeploymentHandle(identity);
    }
}
