package test.devcontainment;

import dev.mazewall.portal.Capability;

public interface DevReadFdService {
    String read(Capability.ReadFd fd);
}
