package test.isolate;

import dev.mazewall.portal.Capability;

public interface GrantAndLogParityService {
    String readGrantAndLog(Capability.ReadFd fd, String tag);
}
