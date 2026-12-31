plugins {
    id("mazewall.quality-conventions")
    id("mazewall.demo-conventions")
    alias(libs.plugins.kotlinPluginSpring)
    // Pinned to 3.5.6: 3.5.7+ SpringBootPropertySource breaks binary compatibility with intentional vulnerableLog4j 2.14.1
    id("org.springframework.boot") version "3.5.6"
}

// Intentionally vulnerable / demo-only pins kept out of root gradle/libs.versions.toml so Dependabot excludes demos/**
val demoSpringBootVersion = "3.5.6"
val demoH2Version = "2.4.240"
val vulnerableLog4jVersion = "2.14.1"
val vulnerableXstreamVersion = "1.4.17"

configurations.all {
    exclude(group = "org.springframework.boot", module = "spring-boot-starter-logging")
    resolutionStrategy {
        force("org.apache.logging.log4j:log4j-api:$vulnerableLog4jVersion")
        force("org.apache.logging.log4j:log4j-core:$vulnerableLog4jVersion")
        force("org.apache.logging.log4j:log4j-jul:$vulnerableLog4jVersion")
        force("org.apache.logging.log4j:log4j-slf4j-impl:$vulnerableLog4jVersion")
        force("com.thoughtworks.xstream:xstream:$vulnerableXstreamVersion")
    }
}

dependencies {
    // Import Spring Boot BOM to resolve Starter versions
    implementation(platform("org.springframework.boot:spring-boot-dependencies:$demoSpringBootVersion"))

    implementation(project(":enforcer"))
    implementation(project(":profiler"))
    implementation(project(":sbob:runtime"))

    // Spring Boot Starters
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-thymeleaf")

    // Database & SQL Injection
    implementation("org.springframework.boot:spring-boot-starter-jdbc")
    implementation("com.h2database:h2:$demoH2Version")

    // Log4Shell (vulnerable Log4j 2.14.1)
    implementation("org.apache.logging.log4j:log4j-api:$vulnerableLog4jVersion")
    implementation("org.apache.logging.log4j:log4j-core:$vulnerableLog4jVersion")
    implementation("org.apache.logging.log4j:log4j-slf4j-impl:$vulnerableLog4jVersion")

    // SnakeYAML for CVE-2022-1471 (Explicitly added for YamlImportService)
    implementation("org.yaml:snakeyaml")

    // XStream 1.4.17 for CVE-2021-39144
    implementation("com.thoughtworks.xstream:xstream:$vulnerableXstreamVersion")

    testImplementation(project(":kernelhound"))
    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation("org.springframework.boot:spring-boot-starter-test")
    testImplementation(kotlin("test"))
    testRuntimeOnly(libs.junit.platform.launcher)
    if (rootProject.findProject(":detekt-rules") != null) {
        "detektPlugins"(project(":detekt-rules")) {
            isTransitive = false
        }
    }
}

tasks.withType<Test> {
    useJUnitPlatform()
    // Fresh JVM permission-evidence fixtures require deterministic native diagnostics.
    environment("LC_ALL", "C")
    // Spring Boot demo installs permanent USER_NOTIF filters served by the shared JVM-lifetime
    // ProfilerDaemon until the JVM shutdown hook runs; external consumers cannot call internal test teardown.
    systemProperty("mazewall.leakAudit.descendants", "false")
    dependsOn(tasks.named("bootJar"))
}

// Analyze the application lifecycle and containment configuration while excluding only
// the controllers and services that intentionally retain vulnerable demo behavior.
detekt {
    source.setFrom(
        files(
            "src/main/kotlin/demo/vulnapp/config",
            "src/main/kotlin/demo/vulnapp/VulnAppApplication.kt",
        ),
    )
    config.setFrom(files("$rootDir/config/detekt/detekt.yml"))
    failOnSeverity = dev.detekt.gradle.extensions.FailOnSeverity.Error
}

ktlint {
    version.set(libs.versions.ktlintEngine.get())
    filter {
        exclude("**/demo/vulnapp/controller/**")
        exclude("**/demo/vulnapp/service/**")
    }
}

tasks.withType<dev.detekt.gradle.Detekt>().configureEach {
    setSource(
        files(
            "src/main/kotlin/demo/vulnapp/config",
            "src/main/kotlin/demo/vulnapp/VulnAppApplication.kt",
        ),
    )
}

tasks.named<org.springframework.boot.gradle.tasks.bundling.BootJar>("bootJar") {
    mainClass.set("demo.vulnapp.VulnAppApplicationKt")
    archiveFileName.set("vulnerable-app.jar")
}

// Executable deserialization fixtures never enter the ordinary application artifact.
val vulnerableFixture =
    sourceSets.create("vulnerableFixture") {
        compileClasspath += sourceSets.main.get().output
        runtimeClasspath += sourceSets.main.get().output
    }
configurations[vulnerableFixture.implementationConfigurationName].extendsFrom(configurations.implementation.get())
configurations[vulnerableFixture.runtimeOnlyConfigurationName].extendsFrom(configurations.runtimeOnly.get())
dependencies {
    // Verify profile gating in tests without placing fixture classes in the main artifact.
    testImplementation(vulnerableFixture.output)
}

tasks.register<org.springframework.boot.gradle.tasks.bundling.BootJar>("isolatedVulnerableFixtureJar") {
    group = "build"
    description = "Builds an executable attack fixture for isolated disposable environments only."
    mainClass.set("demo.vulnapp.VulnAppApplicationKt")
    targetJavaVersion.set(JavaVersion.VERSION_25)
    archiveFileName.set("isolated-vulnerable-fixture.jar")
    classpath(vulnerableFixture.runtimeClasspath)
}

val extractJacocoAgent =
    tasks.register<Copy>("extractJacocoAgent") {
        // org.jacoco.agent is a wrapper jar containing jacocoagent.jar inside.
        // Extract it once so bootRun can reference it as a -javaagent.
        val jacocoAgent = configurations.named("jacocoAgent")
        from(providers.provider { zipTree(jacocoAgent.get().singleFile) }) {
            include("jacocoagent.jar")
        }
        into(layout.buildDirectory.dir("jacoco"))
    }

tasks.named<org.springframework.boot.gradle.tasks.run.BootRun>("bootRun") {
    mainClass.set("demo.vulnapp.VulnAppApplicationKt")
    systemProperty("spring.classformat.ignore", "true")
    systemProperty("org.springframework.boot.logging.LoggingSystem", "none")
    dependsOn(extractJacocoAgent)
    val jacocoExecFile = layout.buildDirectory.file("jacoco/bootRun.exec")
    val jacocoAgentFile = layout.buildDirectory.file("jacoco/jacocoagent.jar")
    // Attach jacocoagent.jar as a -javaagent so runtime coverage is written to
    // build/jacoco/bootRun.exec. We must use doFirst because jvmArgs() wired
    // to a Provider<List<String>> is not supported by BootRun's JavaForkOptions.
    doFirst("attachJacocoAgent") {
        val execFile = jacocoExecFile.get().asFile
        val agentFile = jacocoAgentFile.get().asFile
        execFile.parentFile.mkdirs()
        jvmArgs(
            "-javaagent:${agentFile.absolutePath}" +
                "=destfile=${execFile.absolutePath}" +
                ",includes=demo.vulnapp.*" +
                ",output=file",
        )
    }
}

jacoco {
    toolVersion = libs.versions.jacoco.get()
}

tasks.named<org.gradle.testing.jacoco.tasks.JacocoReport>("jacocoTestReport") {
    executionData.setFrom(layout.buildDirectory.file("jacoco/bootRun.exec"))
    sourceDirectories.setFrom(files("src/main/kotlin"))
    classDirectories.setFrom(files(layout.buildDirectory.dir("classes/kotlin/main")))
    reports {
        html.required.set(true)
        xml.required.set(false)
        csv.required.set(false)
    }
}
