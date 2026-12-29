package test.devcontainment;

public interface DevContainmentService {
    String greet(String name);

    String sleepMillis(long millis);

    String probeSeccompAndFs(String filePath);

    String fail(String message);
}
