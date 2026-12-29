package test.devcontainment;

import io.mazewall.portal.Capability;

public interface DevReadFdService {
    String read(Capability.ReadFd fd);
}
