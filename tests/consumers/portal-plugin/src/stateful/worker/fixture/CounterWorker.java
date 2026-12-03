package fixture;

import java.io.IOException;

public final class CounterWorker implements Counter {
    private long count;
    private final long pid = ProcessHandle.current().pid();

    @Override
    public long increment() {
        return ++count;
    }

    @Override
    public long workerPid() {
        return pid;
    }

    @Override
    public void reject() throws IOException {
        throw new IOException("counter rejected the request");
    }
}
