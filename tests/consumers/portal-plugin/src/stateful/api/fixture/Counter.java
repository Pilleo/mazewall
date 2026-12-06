package fixture;

import java.io.IOException;

public interface Counter {
    long increment();
    long workerPid();
    void reject() throws IOException;
}
