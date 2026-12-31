import org.gradle.api.file.DuplicatesStrategy
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.bundling.Jar
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jlleitschuh.gradle.ktlint.KtlintExtension
import org.jlleitschuh.gradle.ktlint.reporter.ReporterType
import java.security.MessageDigest

plugins {
    alias(libs.plugins.kotlin)
    alias(libs.plugins.ktlint)
    jacoco
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(25))
    }
}

kotlin {
    jvmToolchain(25)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_21)
        freeCompilerArgs.add("-Xjdk-release=21")
        allWarningsAsErrors.set(true)
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(21)
}

configure<KtlintExtension> {
    version.set(libs.versions.ktlintEngine.get())
    verbose.set(true)
    outputToConsole.set(true)
    coloredOutput.set(true)
    reporters {
        reporter(ReporterType.PLAIN)
    }
}

dependencyLocking {
    lockAllConfigurations()
    lockMode.set(LockMode.STRICT)
}

dependencies {
    implementation(libs.snakeyaml.engine)

    testImplementation(kotlin("test"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.test {
    useJUnitPlatform()
    inputs
        .files(
            file("../../.github"),
            file("../../scripts/hooks/pre-commit"),
            file("../../scripts/ci_required_gate.py"),
        ).withPathSensitivity(PathSensitivity.RELATIVE)
    jvmArgs("-Dfile.encoding=UTF-8", "-Dsun.jnu.encoding=UTF-8")
    environment("LC_ALL", "C.UTF-8")
    environment("LANG", "C.UTF-8")
}

jacoco {
    toolVersion = libs.versions.jacoco.get()
}

tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports {
        xml.required.set(true)
        html.required.set(false)
    }
}

val jacocoCoverageVerification =
    tasks.named<JacocoCoverageVerification>("jacocoTestCoverageVerification") {
        dependsOn(tasks.jacocoTestReport)
        violationRules {
            rule {
                element = "BUNDLE"
                limit {
                    counter = "INSTRUCTION"
                    value = "COVEREDRATIO"
                    minimum = "0.80".toBigDecimal()
                }
            }
        }
    }

tasks.check {
    dependsOn(jacocoCoverageVerification)
}

tasks.jar {
    archiveClassifier.set("thin")
}

val sha256File = layout.buildDirectory.file("libs/mazewall-ci.jar.sha256")

tasks.register<Jar>("fatJar") {
    group = "build"
    description = "Builds a reproducible self-contained mazewall-ci executable JAR and SHA-256 sidecar."
    archiveBaseName.set("mazewall-ci")
    archiveVersion.set("")
    archiveClassifier.set("")
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    manifest {
        attributes("Main-Class" to "dev.mazewall.ci.CiMainKt")
    }
    from(sourceSets.main.get().output)
    val runtimeCp = configurations.runtimeClasspath
    dependsOn(runtimeCp)
    from(
        runtimeCp.map { cfg ->
            cfg.map { file ->
                if (file.isDirectory) file else zipTree(file)
            }
        },
    ) {
        exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "META-INF/MANIFEST.MF")
    }
    val jarOut = archiveFile
    val digestOut = sha256File
    outputs.file(digestOut)
    doLast {
        val jarFile = jarOut.get().asFile
        val digestBytes = MessageDigest.getInstance("SHA-256").digest(jarFile.readBytes())
        val hex = digestBytes.joinToString("") { "%02x".format(it) }
        val sidecar = digestOut.get().asFile
        sidecar.parentFile.mkdirs()
        sidecar.writeText("$hex  ${jarFile.name}\n", Charsets.UTF_8)
    }
}
