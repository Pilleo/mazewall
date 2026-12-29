package test.isolate;

import io.mazewall.portal.Capability;

public interface GrantAndLogParityService {
    String readGrantAndLog(Capability.ReadFd fd, String tag);
}
