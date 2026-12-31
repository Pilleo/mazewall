package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobWaivers
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object RealMicronautAotProjectTemplates {
    fun fixtureWaivers(controllerInternalName: String = "com/acme/micronaut/OrdersController"): SbobWaivers =
        SbobWaivers(
            waivers =
                listOf(
                    SbobWaivers.WaiverEntry(
                        id = "SQLITE-JDBC-JNI-01",
                        caller = "org/sqlite/core/NativeDB#*",
                        escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                        allowedTargets =
                            listOf(
                                "org/sqlite/BusyHandler",
                                "org/sqlite/Collation",
                                "org/sqlite/Function",
                                "org/sqlite/Function\$Aggregate",
                                "org/sqlite/Function\$Window",
                                "org/sqlite/ProgressHandler",
                                "org/sqlite/core/DB\$ProgressObserver",
                            ),
                        declaredEffects =
                            setOf(
                                JvmEffect.JVM_EFFECT_FS_READ,
                                JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                                JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
                            ),
                        steadyStateEffects =
                            setOf(
                                JvmEffect.JVM_EFFECT_FS_READ,
                                JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                            ),
                        justification = "Bundled SQLite 3.55.0.0 JNI driver (NativeDB methods)",
                        expiresOnUtc = "2028-12-31",
                        phase0PreInitClass = "org/sqlite/SQLiteJDBCLoader",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-PROBE-EXEC-LOOKUP-01",
                        caller = "$controllerInternalName#probeExec()Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Lookup probe exercising runtime NO_EXEC enforcement",
                        expiresOnUtc = "2028-12-31",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-PROBE-BIND-LOOKUP-01",
                        caller = "$controllerInternalName#probeBindDenied()Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Lookup probe exercising Stage K1 steady-state NET_BIND_LISTEN drop",
                        expiresOnUtc = "2028-12-31",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-PROBE-POISON-FORNAME-01",
                        caller = "$controllerInternalName#probePoison(Ljava/lang/String;)Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Class.forName probe exercising SbobClassFileTransformer poison enforcement",
                        expiresOnUtc = "2028-12-31",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-PROBE-ENCLAVE-READ-LOOKUP-01",
                        caller = "com/acme/micronaut/PureComputeEnclave#sanitizeAndProbeRead(Ljava/lang/String;Ljava/nio/file/Path;)Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Lookup probe exercising @SbobScope enclave FS_READ denial via :sbob:micronaut",
                        expiresOnUtc = "2028-12-31",
                    ),
                ),
        )

    fun writeAppResources(
        resourcesDir: Path,
        dbFile: Path,
    ) {
        val escapedDb = dbFile.toAbsolutePath().toString().replace("\\", "\\\\")
        Files.writeString(
            resourcesDir.resolve("application.properties"),
            """
            micronaut.application.name=orders-mn
            micronaut.server.port=0
            micronaut.server.host=127.0.0.1
            orders.db.url=jdbc:sqlite:$escapedDb
            """.trimIndent() + "\n",
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            resourcesDir.resolve("logback.xml"),
            """
            <configuration>
              <appender name="STDOUT" class="ch.qos.logback.core.ConsoleAppender">
                <encoder>
                  <pattern>%msg%n</pattern>
                </encoder>
              </appender>
              <root level="INFO">
                <appender-ref ref="STDOUT" />
              </root>
            </configuration>
            """.trimIndent() + "\n",
            StandardCharsets.UTF_8,
        )
        val metaInf = Files.createDirectories(resourcesDir.resolve("META-INF"))
        Files.writeString(
            metaInf.resolve("MANIFEST.MF"),
            "Manifest-Version: 1.0\nMain-Class: com.acme.micronaut.Application\n\n",
            StandardCharsets.UTF_8,
        )
    }

    fun appSources(): Map<String, String> = coreModelSources() + endpointSources()

    private fun coreModelSources(): Map<String, String> =
        mapOf(
            "com/acme/micronaut/Application.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.runtime.Micronaut;

                public class Application {
                    public static void main(String[] args) {
                        Micronaut.build(args).deduceEnvironment(false).start();
                    }
                }
                """.trimIndent(),
            "com/acme/micronaut/CreateItemRequest.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.serde.annotation.Serdeable;

                @Serdeable
                public record CreateItemRequest(String name) {}
                """.trimIndent(),
            "com/acme/micronaut/ItemDto.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.serde.annotation.Serdeable;

                @Serdeable
                public record ItemDto(long id, String name) {}
                """.trimIndent(),
            "com/acme/micronaut/ItemsResponse.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.serde.annotation.Serdeable;
                import java.util.List;

                @Serdeable
                public record ItemsResponse(List<ItemDto> items) {}
                """.trimIndent(),
            "com/acme/micronaut/PureComputeEnclave.java" to
                """
                package com.acme.micronaut;

                import dev.mazewall.sbob.annotations.SbobScope;
                import jakarta.inject.Singleton;
                import java.lang.invoke.MethodHandle;
                import java.lang.invoke.MethodHandles;
                import java.lang.invoke.MethodType;
                import java.nio.charset.Charset;
                import java.nio.charset.StandardCharsets;
                import java.nio.file.Files;
                import java.nio.file.Path;
                import java.util.Locale;

                @Singleton
                public class PureComputeEnclave {
                    @SbobScope(id = "pure-compute-enclave")
                    public String sanitizeAndProbeRead(String input, Path readPath) {
                        String computed = input == null ? "" : input.trim().toUpperCase(Locale.ROOT);
                        String readOutcome;
                        try {
                            MethodHandles.Lookup lookup = MethodHandles.lookup();
                            MethodHandle readString = lookup.findStatic(
                                Files.class,
                                "readString",
                                MethodType.methodType(String.class, Path.class, Charset.class)
                            );
                            readString.invoke(readPath, StandardCharsets.UTF_8);
                            readOutcome = "ENCLAVE_READ_ALLOWED";
                        } catch (Throwable ex) {
                            readOutcome = "ENCLAVE_READ_BLOCKED";
                        }
                        return "COMPUTE=" + computed + "|" + readOutcome;
                    }
                }
                """.trimIndent(),
            "com/acme/micronaut/SqliteOrdersRepository.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.context.annotation.Context;
                import io.micronaut.context.annotation.Value;
                import java.sql.Connection;
                import java.sql.DriverManager;
                import java.sql.PreparedStatement;
                import java.sql.ResultSet;
                import java.sql.SQLException;
                import java.sql.Statement;
                import java.util.ArrayList;
                import java.util.List;

                @Context
                public class SqliteOrdersRepository {
                    private final String jdbcUrl;

                    public SqliteOrdersRepository(@Value("${'$'}{orders.db.url}") String jdbcUrl) {
                        this.jdbcUrl = jdbcUrl;
                        initSchema();
                    }

                    private void initSchema() {
                        try (Connection conn = DriverManager.getConnection(jdbcUrl);
                             Statement stmt = conn.createStatement()) {
                            stmt.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)");
                        } catch (SQLException ex) {
                            throw new IllegalStateException("Failed to initialize SQLite schema", ex);
                        }
                    }

                    public ItemDto insert(String name) {
                        try (Connection conn = DriverManager.getConnection(jdbcUrl);
                             PreparedStatement ps = conn.prepareStatement("INSERT INTO items (name) VALUES (?)", Statement.RETURN_GENERATED_KEYS)) {
                            ps.setString(1, name);
                            ps.executeUpdate();
                            try (ResultSet keys = ps.getGeneratedKeys()) {
                                long id = keys.next() ? keys.getLong(1) : -1L;
                                return new ItemDto(id, name);
                            }
                        } catch (SQLException ex) {
                            throw new IllegalStateException("Failed to insert item", ex);
                        }
                    }

                    public List<ItemDto> listAll() {
                        List<ItemDto> out = new ArrayList<>();
                        try (Connection conn = DriverManager.getConnection(jdbcUrl);
                             Statement stmt = conn.createStatement();
                             ResultSet rs = stmt.executeQuery("SELECT id, name FROM items ORDER BY id")) {
                            while (rs.next()) {
                                out.add(new ItemDto(rs.getLong(1), rs.getString(2)));
                            }
                            return out;
                        } catch (SQLException ex) {
                            throw new IllegalStateException("Failed to query items", ex);
                        }
                    }
                }
                """.trimIndent(),
        )

    private fun endpointSources(): Map<String, String> =
        mapOf(
            "com/acme/micronaut/ReadyPortStartupListener.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.context.event.ApplicationEventListener;
                import io.micronaut.core.order.Ordered;
                import io.micronaut.runtime.server.event.ServerStartupEvent;
                import jakarta.inject.Singleton;

                @Singleton
                public class ReadyPortStartupListener implements ApplicationEventListener<ServerStartupEvent>, Ordered {
                    @Override
                    public int getOrder() {
                        return Ordered.LOWEST_PRECEDENCE;
                    }

                    @Override
                    public void onApplicationEvent(ServerStartupEvent event) {
                        System.out.println("READY_PORT=" + event.getSource().getPort());
                        System.out.flush();
                    }
                }
                """.trimIndent(),
            "com/acme/micronaut/OrdersController.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.http.MediaType;
                import io.micronaut.http.annotation.Body;
                import io.micronaut.http.annotation.Controller;
                import io.micronaut.http.annotation.Get;
                import io.micronaut.http.annotation.Post;
                import io.micronaut.http.annotation.QueryValue;
                import java.io.IOException;
                import java.lang.invoke.MethodHandle;
                import java.lang.invoke.MethodHandles;
                import java.lang.invoke.MethodType;
                import java.net.ServerSocket;
                import java.nio.charset.StandardCharsets;
                import java.nio.file.Files;
                import java.nio.file.Path;

                @Controller("/")
                public class OrdersController {
                    private final SqliteOrdersRepository repository;
                    private final PureComputeEnclave enclave;

                    public OrdersController(SqliteOrdersRepository repository, PureComputeEnclave enclave) {
                        this.repository = repository;
                        this.enclave = enclave;
                    }

                    @Post(uri = "/items", consumes = MediaType.APPLICATION_JSON, produces = MediaType.APPLICATION_JSON)
                    public ItemDto createItem(@Body CreateItemRequest req) {
                        return repository.insert(req.name());
                    }

                    @Get(uri = "/items", produces = MediaType.APPLICATION_JSON)
                    public ItemsResponse listItems() {
                        return new ItemsResponse(repository.listAll());
                    }

                    @Get(uri = "/enclave", produces = MediaType.TEXT_PLAIN)
                    public String runEnclave(@QueryValue String value, @QueryValue String readPath) {
                        String enclaveResult = enclave.sanitizeAndProbeRead(value, Path.of(readPath));
                        String hostRead;
                        try {
                            hostRead = Files.readString(Path.of(readPath), StandardCharsets.UTF_8).trim();
                        } catch (IOException ex) {
                            hostRead = "HOST_READ_FAILED:" + ex.getClass().getSimpleName();
                        }
                        return enclaveResult + "|HOST_READ=" + hostRead;
                    }

                    @Get(uri = "/probe/exec", produces = MediaType.TEXT_PLAIN)
                    public String probeExec() {
                        try {
                            MethodHandles.Lookup lookup = MethodHandles.lookup();
                            MethodHandle start = lookup.findVirtual(ProcessBuilder.class, "start", MethodType.methodType(Process.class));
                            ProcessBuilder pb = new ProcessBuilder("/bin/true");
                            Process proc = (Process) start.invoke(pb);
                            proc.waitFor();
                            return "EXEC_ALLOWED";
                        } catch (Throwable ex) {
                            return "EXEC_BLOCKED";
                        }
                    }

                    @Get(uri = "/probe/poison", produces = MediaType.TEXT_PLAIN)
                    public String probePoison(@QueryValue String className) {
                        try {
                            Class.forName(className, true, OrdersController.class.getClassLoader());
                            return "POISON_ALLOWED";
                        } catch (LinkageError | ClassNotFoundException | SecurityException ex) {
                            return "POISON_BLOCKED";
                        }
                    }

                    @Get(uri = "/probe/write-denied", produces = MediaType.TEXT_PLAIN)
                    public String probeWriteDenied(@QueryValue String path) {
                        try {
                            Files.writeString(Path.of(path), "escape", StandardCharsets.UTF_8);
                            return "WRITE_ALLOWED";
                        } catch (IOException | SecurityException ex) {
                            return "WRITE_BLOCKED";
                        }
                    }

                    @Get(uri = "/probe/bind-denied", produces = MediaType.TEXT_PLAIN)
                    public String probeBindDenied() {
                        try {
                            MethodHandles.Lookup lookup = MethodHandles.lookup();
                            MethodHandle ctor = lookup.findConstructor(ServerSocket.class, MethodType.methodType(void.class, int.class));
                            try (ServerSocket socket = (ServerSocket) ctor.invoke(0)) {
                                return "BIND_ALLOWED:" + socket.getLocalPort();
                            }
                        } catch (Throwable ex) {
                            return "BIND_BLOCKED";
                        }
                    }
                }
                """.trimIndent(),
            "com/acme/micronaut/DeadRceGadget.java" to
                """
                package com.acme.micronaut;

                import java.io.IOException;

                public class DeadRceGadget {
                    public static Process trigger() throws IOException {
                        return Runtime.getRuntime().exec(new String[]{"id"});
                    }
                }
                """.trimIndent(),
        )
}
