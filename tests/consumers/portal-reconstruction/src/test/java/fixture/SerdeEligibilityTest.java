package fixture;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SerdeEligibilityTest {
    @TempDir
    Path directory;

    @Test
    void pinnedProcessorRejectsUnsupportedIdentityBeforePackaging() throws Exception {
        var source = directory.resolve("Candidate.java");
        var ordinary = """
            package eligibility;
            import com.fasterxml.jackson.annotation.JsonIdentityInfo;
            import com.fasterxml.jackson.annotation.ObjectIdGenerators;
            import io.micronaut.serde.annotation.Serdeable;

            @Serdeable.Deserializable
            public record Candidate(String label) {}
            """;
        Files.writeString(source, ordinary);
        var diagnostics = directory.resolve("javac.log");
        int supportedExit = compile(source, diagnostics);
        assertEquals(0, supportedExit, Files.readString(diagnostics));

        Files.writeString(source, ordinary.replace("@Serdeable.Deserializable", """
            @JsonIdentityInfo(generator = ObjectIdGenerators.PropertyGenerator.class, property = "label")
            @Serdeable.Deserializable
            """));
        assertNotEquals(0, compile(source, diagnostics));
        var error = Files.readString(diagnostics);
        assertTrue(error.contains("JsonIdentityInfo") && error.contains("not supported"), error);
    }

    private int compile(Path source, Path diagnostics) throws Exception {
        var output = Files.createTempDirectory(directory, "classes");
        var javac = Path.of(System.getProperty("java.home"), "bin", "javac");
        var process = new ProcessBuilder(
            javac.toString(), "-d", output.toString(),
            "-classpath", System.getProperty("fixture.workerCompilePath"),
            "-processorpath", System.getProperty("fixture.serdeProcessorPath"),
            source.toString()
        ).redirectErrorStream(true).redirectOutput(diagnostics.toFile()).start();
        try {
            assertTrue(process.waitFor(20, TimeUnit.SECONDS), "javac did not exit");
            return process.exitValue();
        } finally {
            if (process.isAlive()) {
                process.destroyForcibly();
                process.waitFor(5, TimeUnit.SECONDS);
            }
        }
    }

}
