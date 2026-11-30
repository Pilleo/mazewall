import org.gradle.api.artifacts.VersionCatalogsExtension
import org.gradle.api.artifacts.component.ModuleComponentIdentifier

plugins {
    id("mazewall.quality-conventions")
}

val consumerVerification =
    sourceSets.create("consumerVerification") {
        kotlin.srcDir("tests/repository/src/consumerVerification/kotlin")
        // Consumer fixtures need shared process support, not the aggregate architecture SDK runtime.
        compileClasspath +=
            files(
                configurations["sharedTestRuntimeClasspath"],
                sourceSets["sharedTest"].output,
                configurations.testRuntimeClasspath
                    .get()
                    .incoming
                    .artifactView {
                        componentFilter { id ->
                            id is ModuleComponentIdentifier &&
                                (id.group.startsWith("org.junit.") || id.group in setOf("org.opentest4j", "org.apiguardian"))
                        }
                    }.files,
            )
        runtimeClasspath += output + compileClasspath
    }

tasks.named<com.github.spotbugs.snom.SpotBugsTask>("spotbugsConsumerVerification") {
    // JUnit's compile-only API annotations are absent from the consumer harness's runtime-derived classpath.
    auxClassPaths.from(configurations.testCompileClasspath)
}

val libs = extensions.getByType<VersionCatalogsExtension>().named("libs")
dependencies {
    add(consumerVerification.implementationConfigurationName, libs.findLibrary("kotlinxSerialization").get())
}

val verificationInputs =
    listOf(
        ".github/workflows/benchmarks.yml",
        ".github/workflows/ci.yml",
        "build.gradle.kts",
        "demos/spring-report-api/build.gradle",
        "tests/consumers/stage.init.gradle",
        "gradlew",
        "gradle/wrapper/gradle-wrapper.jar",
        "gradle/wrapper/gradle-wrapper.properties",
    ).map(layout.projectDirectory::file)

tasks.register<Test>("consumerHarnessTest") {
    group = "verification"
    description = "Checks portable consumer harness ownership without requiring published applications."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { excludeTags("packaged-consumer", "consumer-bootstrap", "consumer-native", "boundary-evidence", "optional-integration", "lockdown-consumer", "build-logic") }
    inputs.files(verificationInputs)
        .withPropertyName("ciVerificationInputs")
        .withPathSensitivity(PathSensitivity.RELATIVE)
}

tasks.register<Test>("consumerBuildLogicTest") {
    group = "verification"
    description = "Runs Gradle-backed consumer regressions in the required build-logic lane."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { includeTags("build-logic") }
    inputs.files(verificationInputs)
        .withPropertyName("ciVerificationInputs")
        .withPathSensitivity(PathSensitivity.RELATIVE)
}
tasks.named("check") { dependsOn("consumerHarnessTest", "consumerBuildLogicTest") }

tasks.register<Test>("consumerCheck") {
    group = "verification"
    description = "Verifies independent Java and stable Kotlin consumers of real publications on JDK 25."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { includeTags("packaged-consumer") }
    systemProperty("consumerWorkspace", layout.projectDirectory.asFile.absolutePath)
    for (name in listOf("consumerRepository", "consumerVersion", "consumerKotlinVersion", "consumerEvidence", "consumerWriteLocks", "verificationLock")) {
        providers.gradleProperty(name).orNull?.let { systemProperty(name, it) }
    }
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}

tasks.matching { it.name == "unitCheck" }.configureEach { dependsOn("consumerHarnessTest") }

tasks.register<Test>("verifyIntegrationBoundaryEvidence") {
    group = "verification"
    description = "Validates bounded boundary observations and corruption controls; custody authentication remains separate."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { includeTags("boundary-evidence") }
    for (name in listOf("boundaryRaw", "boundaryCustody")) {
        providers.gradleProperty(name).orNull?.let { systemProperty(name, it) }
    }
    testLogging.showStandardStreams = true
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}

tasks.register<Test>("consumerBootstrapCheck") {
    group = "verification"
    description = "Exercises real Portal producer freshness and packaging in a disposable checkout."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { includeTags("consumer-bootstrap") }
    systemProperty("consumerWorkspace", layout.projectDirectory.asFile.absolutePath)
    providers.gradleProperty("verificationLock").orNull?.let { systemProperty("verificationLock", it) }
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}

tasks.register<Test>("consumerNativeCheck") {
    group = "verification"
    description = "Checks finished publication bytes, external fixture review and required native application effects."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { includeTags("consumer-native") }
    maxParallelForks = 1
    systemProperty("consumerWorkspace", layout.projectDirectory.asFile.absolutePath)
    for (name in listOf("verificationLock", "consumerRepository", "consumerVersion", "consumerRevision", "consumerKoogJar", "consumerBootJar", "consumerEvidence")) {
        providers.gradleProperty(name).orNull?.let { systemProperty(name, it) }
    }
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}

tasks.register<Test>("optionalIntegrationCheck") {
    group = "verification"
    description = "Stages exact optional publications and verifies real Koog, JDBC/Security and finished Boot consumers."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { includeTags("optional-integration") }
    maxParallelForks = 1
    systemProperty("consumerWorkspace", layout.projectDirectory.asFile.absolutePath)
    providers.gradleProperty("verificationLock").orNull?.let { systemProperty("verificationLock", it) }
    testLogging.showStandardStreams = true
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}

tasks.register<Test>("lockdownConsumerCheck") {
    group = "verification"
    description = "Stages only :lockdown and verifies JDK 22/25 external classpath, JPMS, and Kotlin packaged consumers."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { includeTags("lockdown-consumer") }
    maxParallelForks = 1
    systemProperty("consumerWorkspace", layout.projectDirectory.asFile.absolutePath)
    for (name in listOf("consumerKotlinVersion", "consumerJdks")) {
        providers.gradleProperty(name).orNull?.let { systemProperty(name, it) }
    }
    testLogging.showStandardStreams = true
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}
