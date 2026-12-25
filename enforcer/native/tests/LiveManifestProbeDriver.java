import java.nio.file.Files;
import java.nio.file.Path;

public final class LiveManifestProbeDriver {
    private static native void dump0();

    public static void main(String[] args) throws Exception {
        // Trigger both open0 and openat0 so libnio.so lazy PLT slots are resolved.
        try (var in = Files.newInputStream(Path.of("/dev/null"))) {
            in.read();
        }
        try (var dir = Files.newDirectoryStream(Path.of("/tmp"))) {
            dir.iterator().hasNext();
        }
        for (String name : args) {
            Class.forName(name, false, ClassLoader.getSystemClassLoader());
        }
        dump0();
    }
}
