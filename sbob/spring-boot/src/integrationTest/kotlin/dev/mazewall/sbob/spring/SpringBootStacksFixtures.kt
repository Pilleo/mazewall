package dev.mazewall.sbob.spring

import org.junit.jupiter.api.Assertions.assertTrue
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarInputStream
import java.util.zip.ZipFile

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object SpringBootStacksFixtures {
    fun stageHibernateMetadataRepo(repoRoot: Path): Path {
        val metadataDir = repoRoot.resolve("metadata")
        val hibernateDir = metadataDir.resolve("org.hibernate.orm/hibernate-core")
        val versionDir = hibernateDir.resolve("7.x")
        Files.createDirectories(versionDir)
        Files.writeString(
            metadataDir.resolve("index.json"),
            """[{"directory":"org.hibernate.orm/hibernate-core","module":"org.hibernate.orm:hibernate-core"}]""",
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            hibernateDir.resolve("index.json"),
            """[{"metadata-version":"7.x","default-for":"7\\..*","latest":true}]""",
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            versionDir.resolve("reachability-metadata.json"),
            """
            {
              "reflection": [
                {"type": "org.hibernate.persister.entity.SingleTableEntityPersister", "allPublicConstructors": true},
                {"type": "org.hibernate.persister.entity.JoinedSubclassEntityPersister", "allPublicConstructors": true},
                {"type": "org.hibernate.persister.entity.UnionSubclassEntityPersister", "allPublicConstructors": true},
                {"type": "org.hibernate.persister.collection.BasicCollectionPersister", "allPublicConstructors": true},
                {"type": "org.hibernate.persister.collection.OneToManyPersister", "allPublicConstructors": true}
              ]
            }
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        return repoRoot
    }

    fun assertNoTomcatClassesInFatJar(sealedJar: Path) {
        val offending = mutableListOf<String>()
        ZipFile(sealedJar.toFile()).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                val name = entry.name
                if (name.startsWith("BOOT-INF/lib/") && name.endsWith(".jar")) {
                    if (name.contains("tomcat", ignoreCase = true)) offending.add(name)
                    zip.getInputStream(entry).use { collectNestedTomcatEntries(name, it, offending) }
                } else if (isTomcatClassEntry(name.removePrefix("BOOT-INF/classes/"))) {
                    offending.add(name)
                }
            }
        }
        assertTrue(offending.isEmpty(), "WebFlux Fat JAR must not contain Tomcat JARs or classes: $offending")
    }

    private fun collectNestedTomcatEntries(
        jarName: String,
        stream: java.io.InputStream,
        offending: MutableList<String>,
    ) {
        JarInputStream(stream).use { jis ->
            var nested = jis.nextJarEntry
            while (nested != null) {
                if (isTomcatClassEntry(nested.name)) offending.add("$jarName!/${nested.name}")
                nested = jis.nextJarEntry
            }
        }
    }

    private fun isTomcatClassEntry(entryName: String): Boolean = entryName.startsWith("org/apache/catalina/") || entryName.startsWith("org/apache/tomcat/")

    private fun commonSources(): Map<String, String> =
        mapOf(
            "com/acme/orders/ReadinessReporter.java" to RealSpringBootAotHarness.commonReadinessReporterJava(),
            "com/acme/orders/PureComputeEnclave.java" to RealSpringBootAotHarness.commonPureComputeEnclaveJava(),
            "com/acme/orders/CreateItemRequest.java" to RealSpringBootAotHarness.commonCreateItemRequestJava(),
            "com/acme/orders/ItemDto.java" to RealSpringBootAotHarness.commonItemDtoJava(),
            "com/acme/orders/ItemsResponse.java" to RealSpringBootAotHarness.commonItemsResponseJava(),
            "com/acme/orders/DeadRceGadget.java" to RealSpringBootAotHarness.commonDeadRceGadgetJava(),
        )

    fun securitySources(): Map<String, String> =
        commonSources() +
            mapOf(
                "com/acme/orders/SecurityOrdersApplication.java" to securityAppJava(),
                "com/acme/orders/AdminItemService.java" to adminItemServiceJava(),
                "com/acme/orders/SecurityItemController.java" to securityItemControllerJava(),
            )

    fun webFluxSources(): Map<String, String> =
        commonSources() +
            mapOf(
                "com/acme/orders/WebFluxOrdersApplication.java" to webFluxAppJava(),
                "com/acme/orders/WebFluxItemController.java" to webFluxControllerJava(),
            )

    fun jpaSources(): Map<String, String> =
        commonSources() +
            mapOf(
                "com/acme/orders/JpaOrdersApplication.java" to jpaAppJava(),
                "com/acme/orders/NoOpBytecodeServiceContributor.java" to noOpBytecodeServiceContributorJava(),
                "com/acme/orders/ItemEntity.java" to itemEntityJava(),
                "com/acme/orders/ItemRepository.java" to itemRepositoryJava(),
                "com/acme/orders/JpaItemService.java" to jpaItemServiceJava(),
                "com/acme/orders/JpaItemController.java" to jpaControllerJava(),
            )

    private fun noOpBytecodeServiceContributorJava(): String =
        """
        package com.acme.orders;

        import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
        import org.hibernate.bytecode.internal.none.BytecodeProviderImpl;
        import org.hibernate.bytecode.spi.BytecodeProvider;
        import org.hibernate.service.spi.ServiceContributor;

        public final class NoOpBytecodeServiceContributor implements ServiceContributor {
            @Override
            public void contribute(StandardServiceRegistryBuilder serviceRegistryBuilder) {
                serviceRegistryBuilder.addService(BytecodeProvider.class, new BytecodeProviderImpl());
            }
        }
        """.trimIndent()

    private fun securityAppJava(): String =
        """
        package com.acme.orders;

        import dev.mazewall.sbob.spring.SbobRuntimeContext;
        import org.springframework.boot.ApplicationRunner;
        import org.springframework.boot.SpringApplication;
        import org.springframework.boot.autoconfigure.SpringBootApplication;
        import org.springframework.boot.context.event.ApplicationReadyEvent;
        import org.springframework.context.ApplicationListener;
        import org.springframework.context.annotation.Bean;
        import org.springframework.core.env.Environment;
        import org.springframework.jdbc.core.JdbcTemplate;
        import org.springframework.security.config.Customizer;
        import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
        import org.springframework.security.config.annotation.web.builders.HttpSecurity;
        import org.springframework.security.core.userdetails.User;
        import org.springframework.security.core.userdetails.UserDetailsService;
        import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
        import org.springframework.security.crypto.password.PasswordEncoder;
        import org.springframework.security.provisioning.InMemoryUserDetailsManager;
        import org.springframework.security.web.SecurityFilterChain;

        @SpringBootApplication
        @EnableMethodSecurity
        public class SecurityOrdersApplication {
            public static void main(String[] args) {
                SpringApplication.run(SecurityOrdersApplication.class, args);
            }

            @Bean
            public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
                http
                    .csrf(csrf -> csrf.disable())
                    .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/health", "/probe/**", "/enclave").permitAll()
                        .anyRequest().authenticated())
                    .httpBasic(Customizer.withDefaults());
                return http.build();
            }

            @Bean
            public PasswordEncoder passwordEncoder() {
                return new BCryptPasswordEncoder();
            }

            @Bean
            public UserDetailsService userDetailsService(PasswordEncoder encoder) {
                return new InMemoryUserDetailsManager(
                    User.withUsername("user").password(encoder.encode("userpass")).roles("USER").build(),
                    User.withUsername("admin").password(encoder.encode("adminpass")).roles("ADMIN").build()
                );
            }

            @Bean
            public ApplicationRunner sqliteSchemaInit(JdbcTemplate jdbcTemplate) {
                return args -> jdbcTemplate.execute(
                    "CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)"
                );
            }

            @Bean
            public ApplicationListener<ApplicationReadyEvent> readinessReporter(
                    Environment env,
                    SbobRuntimeContext runtimeContext) {
                return new ReadinessReporter(env, runtimeContext);
            }
        }
        """.trimIndent()

    private fun adminItemServiceJava(): String =
        """
        package com.acme.orders;

        import org.springframework.jdbc.core.JdbcTemplate;
        import org.springframework.security.access.prepost.PreAuthorize;
        import org.springframework.stereotype.Service;

        @Service
        public class AdminItemService {
            private final JdbcTemplate jdbcTemplate;

            public AdminItemService(JdbcTemplate jdbcTemplate) {
                this.jdbcTemplate = jdbcTemplate;
            }

            @PreAuthorize("hasRole('ADMIN')")
            public ItemDto createItem(String name) {
                String trimmed = name.trim();
                jdbcTemplate.update("INSERT INTO items(name) VALUES (?)", trimmed);
                return jdbcTemplate.queryForObject(
                    "SELECT id, name FROM items WHERE name = ? ORDER BY id DESC LIMIT 1",
                    (rs, rowNum) -> new ItemDto(rs.getLong("id"), rs.getString("name")),
                    trimmed
                );
            }
        }
        """.trimIndent()

    private fun securityItemControllerJava(): String =
        """
        package com.acme.orders;

        import dev.mazewall.sbob.spring.SbobEnclaveDispatcher;
        import dev.mazewall.sbob.spring.SbobRuntimeContext;
        import org.springframework.jdbc.core.JdbcTemplate;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.PostMapping;
        import org.springframework.web.bind.annotation.RequestBody;
        import org.springframework.web.bind.annotation.RequestParam;
        import org.springframework.web.bind.annotation.RestController;
        import java.io.IOException;
        import java.lang.invoke.MethodHandles;
        import java.lang.invoke.MethodType;
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.util.List;

        @RestController
        public class SecurityItemController {
            private final JdbcTemplate jdbcTemplate;
            private final AdminItemService adminItemService;
            private final PureComputeEnclave enclave;
            private final SbobEnclaveDispatcher dispatcher;
            private final SbobRuntimeContext runtimeContext;

            public SecurityItemController(
                    JdbcTemplate jdbcTemplate,
                    AdminItemService adminItemService,
                    PureComputeEnclave enclave,
                    SbobEnclaveDispatcher dispatcher,
                    SbobRuntimeContext runtimeContext) {
                this.jdbcTemplate = jdbcTemplate;
                this.adminItemService = adminItemService;
                this.enclave = enclave;
                this.dispatcher = dispatcher;
                this.runtimeContext = runtimeContext;
            }

            @GetMapping("/health")
            public String health() {
                if (runtimeContext.stageK1Receipt() == null) {
                    throw new IllegalStateException("Stage K1 receipt missing during live request");
                }
                return "OK";
            }

            @PostMapping("/api/admin/items")
            public ItemDto createAdminItem(@RequestBody CreateItemRequest request) {
                return adminItemService.createItem(request.name());
            }

            @GetMapping("/api/items")
            public ItemsResponse listItemsJson() {
                List<ItemDto> rows =
                    jdbcTemplate.query(
                        "SELECT id, name FROM items ORDER BY id",
                        (rs, rowNum) -> new ItemDto(rs.getLong("id"), rs.getString("name"))
                    );
                return new ItemsResponse(rows);
            }

        ${RealSpringBootAotHarness.commonProbeMethodsJava("SecurityItemController")}
        }
        """.trimIndent()

    private fun webFluxAppJava(): String =
        """
        package com.acme.orders;

        import dev.mazewall.sbob.spring.SbobRuntimeContext;
        import org.springframework.boot.SpringApplication;
        import org.springframework.boot.autoconfigure.SpringBootApplication;
        import org.springframework.boot.context.event.ApplicationReadyEvent;
        import org.springframework.context.ApplicationListener;
        import org.springframework.context.annotation.Bean;
        import org.springframework.core.env.Environment;

        @SpringBootApplication
        public class WebFluxOrdersApplication {
            public static void main(String[] args) {
                SpringApplication.run(WebFluxOrdersApplication.class, args);
            }

            @Bean
            public ApplicationListener<ApplicationReadyEvent> readinessReporter(
                    Environment env,
                    SbobRuntimeContext runtimeContext) {
                return new ReadinessReporter(env, runtimeContext);
            }
        }
        """.trimIndent()

    private fun webFluxControllerJava(): String =
        """
        package com.acme.orders;

        import dev.mazewall.sbob.spring.SbobEnclaveDispatcher;
        import dev.mazewall.sbob.spring.SbobRuntimeContext;
        import org.springframework.http.HttpStatus;
        import org.springframework.http.ProblemDetail;
        import org.springframework.http.ResponseEntity;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.PostMapping;
        import org.springframework.web.bind.annotation.RequestBody;
        import org.springframework.web.bind.annotation.RequestParam;
        import org.springframework.web.bind.annotation.RestController;
        import reactor.core.publisher.Mono;
        import java.io.IOException;
        import java.lang.invoke.MethodHandles;
        import java.lang.invoke.MethodType;
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.util.List;
        import java.util.concurrent.CopyOnWriteArrayList;
        import java.util.concurrent.atomic.AtomicLong;

        @RestController
        public class WebFluxItemController {
            private final CopyOnWriteArrayList<ItemDto> items = new CopyOnWriteArrayList<>();
            private final AtomicLong ids = new AtomicLong();
            private final PureComputeEnclave enclave;
            private final SbobEnclaveDispatcher dispatcher;
            private final SbobRuntimeContext runtimeContext;

            public WebFluxItemController(
                    PureComputeEnclave enclave,
                    SbobEnclaveDispatcher dispatcher,
                    SbobRuntimeContext runtimeContext) {
                this.enclave = enclave;
                this.dispatcher = dispatcher;
                this.runtimeContext = runtimeContext;
            }

            @GetMapping("/health")
            public Mono<String> health() {
                if (runtimeContext.stageK1Receipt() == null) {
                    return Mono.error(new IllegalStateException("Stage K1 receipt missing during live request"));
                }
                return Mono.just("OK");
            }

            @PostMapping("/api/items")
            public Mono<ResponseEntity<?>> createItem(@RequestBody CreateItemRequest request) {
                if (request == null || request.name() == null || request.name().isBlank()) {
                    ProblemDetail problem =
                        ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, "Item name must not be blank");
                    return Mono.just(ResponseEntity.of(problem).build());
                }
                ItemDto dto = new ItemDto(ids.incrementAndGet(), request.name().trim());
                items.add(dto);
                return Mono.just(ResponseEntity.ok(dto));
            }

            @GetMapping("/api/items")
            public Mono<ItemsResponse> listItems() {
                return Mono.just(new ItemsResponse(List.copyOf(items)));
            }

        ${RealSpringBootAotHarness.commonProbeMethodsJava("WebFluxItemController")}
        }
        """.trimIndent()

    private fun jpaAppJava(): String =
        """
        package com.acme.orders;

        import dev.mazewall.sbob.spring.SbobRuntimeContext;
        import org.hibernate.bytecode.internal.none.BytecodeProviderImpl;
        import org.hibernate.cfg.BytecodeSettings;
        import org.springframework.boot.SpringApplication;
        import org.springframework.boot.autoconfigure.SpringBootApplication;
        import org.springframework.boot.context.event.ApplicationReadyEvent;
        import org.springframework.boot.hibernate.autoconfigure.HibernatePropertiesCustomizer;
        import org.springframework.context.ApplicationListener;
        import org.springframework.context.annotation.Bean;
        import org.springframework.core.env.Environment;

        @SpringBootApplication
        public class JpaOrdersApplication {
            public static void main(String[] args) {
                SpringApplication.run(JpaOrdersApplication.class, args);
            }

            @Bean
            public HibernatePropertiesCustomizer noOpBytecodeProviderCustomizer() {
                return properties -> properties.put(
                    BytecodeSettings.BYTECODE_PROVIDER_INSTANCE,
                    new BytecodeProviderImpl()
                );
            }

            @Bean
            public ApplicationListener<ApplicationReadyEvent> readinessReporter(
                    Environment env,
                    SbobRuntimeContext runtimeContext) {
                return new ReadinessReporter(env, runtimeContext);
            }
        }
        """.trimIndent()

    private fun itemEntityJava(): String =
        """
        package com.acme.orders;

        import jakarta.persistence.Column;
        import jakarta.persistence.Entity;
        import jakarta.persistence.GeneratedValue;
        import jakarta.persistence.GenerationType;
        import jakarta.persistence.Id;
        import jakarta.persistence.Table;

        @Entity
        @Table(name = "items")
        public final class ItemEntity {
            @Id
            @GeneratedValue(strategy = GenerationType.IDENTITY)
            private Long id;

            @Column(nullable = false)
            private String name;

            public ItemEntity() {}

            public ItemEntity(String name) {
                this.name = name;
            }

            public Long getId() {
                return id;
            }

            public String getName() {
                return name;
            }

            public void setName(String name) {
                this.name = name;
            }
        }
        """.trimIndent()

    private fun itemRepositoryJava(): String =
        """
        package com.acme.orders;

        import org.springframework.data.jpa.repository.JpaRepository;

        public interface ItemRepository extends JpaRepository<ItemEntity, Long> {}
        """.trimIndent()

    private fun jpaItemServiceJava(): String =
        """
        package com.acme.orders;

        import org.springframework.stereotype.Service;
        import org.springframework.transaction.annotation.Transactional;
        import java.util.List;

        @Service
        public class JpaItemService {
            private final ItemRepository repository;

            public JpaItemService(ItemRepository repository) {
                this.repository = repository;
            }

            @Transactional
            public ItemDto create(String name) {
                ItemEntity saved = repository.save(new ItemEntity(name.trim()));
                return new ItemDto(saved.getId(), saved.getName());
            }

            @Transactional(readOnly = true)
            public List<ItemDto> listAll() {
                return repository.findAll().stream()
                    .map(entity -> new ItemDto(entity.getId(), entity.getName()))
                    .toList();
            }
        }
        """.trimIndent()

    private fun jpaControllerJava(): String =
        """
        package com.acme.orders;

        import dev.mazewall.sbob.spring.SbobEnclaveDispatcher;
        import dev.mazewall.sbob.spring.SbobRuntimeContext;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.PostMapping;
        import org.springframework.web.bind.annotation.RequestBody;
        import org.springframework.web.bind.annotation.RequestParam;
        import org.springframework.web.bind.annotation.RestController;
        import java.io.IOException;
        import java.lang.invoke.MethodHandles;
        import java.lang.invoke.MethodType;
        import java.nio.file.Files;
        import java.nio.file.Path;

        @RestController
        public class JpaItemController {
            private final JpaItemService itemService;
            private final PureComputeEnclave enclave;
            private final SbobEnclaveDispatcher dispatcher;
            private final SbobRuntimeContext runtimeContext;

            public JpaItemController(
                    JpaItemService itemService,
                    PureComputeEnclave enclave,
                    SbobEnclaveDispatcher dispatcher,
                    SbobRuntimeContext runtimeContext) {
                this.itemService = itemService;
                this.enclave = enclave;
                this.dispatcher = dispatcher;
                this.runtimeContext = runtimeContext;
            }

            @GetMapping("/health")
            public String health() {
                if (runtimeContext.stageK1Receipt() == null) {
                    throw new IllegalStateException("Stage K1 receipt missing during live request");
                }
                return "OK";
            }

            @PostMapping("/api/items")
            public ItemDto createItem(@RequestBody CreateItemRequest request) {
                return itemService.create(request.name());
            }

            @GetMapping("/api/items")
            public ItemsResponse listItems() {
                return new ItemsResponse(itemService.listAll());
            }

        ${RealSpringBootAotHarness.commonProbeMethodsJava("JpaItemController")}
        }
        """.trimIndent()
}
