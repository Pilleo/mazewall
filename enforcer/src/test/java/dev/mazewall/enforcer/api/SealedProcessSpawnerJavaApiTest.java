package dev.mazewall.enforcer.api;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SealedProcessSpawnerJavaApiTest {
    @Test
    void buildsTypedTemplateAndSpawnerCatalogInJava(@TempDir Path tempDir) throws Exception {
        Path ro = Files.createDirectory(tempDir.resolve("input"));
        Path rw = Files.createDirectory(tempDir.resolve("output"));
        Path echoBin = Path.of("/bin/echo").toRealPath();

        SealedCommandTemplate template = SealedCommandTemplate.builder(echoBin)
                .workingDir(tempDir)
                .allowReadOnly(ro)
                .allowReadWrite(rw)
                .networkPolicy(ProcessNetworkPolicy.denyAll())
                .arg(ArgSlot.enumChoice("mode", Set.of("fast", "safe")))
                .arg(ArgSlot.boundedInt("count", 1, 10))
                .arg(ArgSlot.token("label", "^[a-z]+$", 16))
                .arg(ArgSlot.scopedPath("inFile", ro, false))
                .maxDuration(Duration.ofSeconds(15))
                .build();

        assertEquals(Set.of("mode", "count", "label", "inFile"), template.getSlotNames());

        SealedProcessSpawner.Builder builder = SealedProcessSpawner.builder()
                .register("echo-job", template)
                .maxConcurrentChildren(4);
        assertTrue(builder != null);
    }
}
