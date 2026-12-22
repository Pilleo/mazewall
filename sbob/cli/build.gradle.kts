import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
    application
}

base {
    archivesName.set("sbob-${project.name}")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "sbob-${project.name}"
            from(components["java"])
        }
    }
}

kotlin {
    jvmToolchain(25)
    explicitApi()
    compilerOptions {
        optIn.set(emptyList())
    }
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation()
}

afterEvaluate {
    tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
        val cleanArgs =
            compilerOptions.freeCompilerArgs
                .get()
                .toList()
                .filterNot { it.contains("MazewallInternal") }
        compilerOptions.freeCompilerArgs.set(cleanArgs)
        compilerOptions.optIn.set(emptyList())
    }
}

application {
    mainClass.set("io.mazewall.sbob.cli.SbobCli")
}

tasks.withType<Jar>().configureEach {
    manifest {
        attributes("Automatic-Module-Name" to "io.mazewall.sbob.cli")
    }
}

dependencies {
    api(project(":sbob:annotations"))
    api(project(":sbob:schema"))
    api(project(":sbob:core"))
    api(project(":sbob:graalvm-feature"))

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.platform.launcher)
}

pitest {
    targetClasses.set(
        setOf(
            "io.mazewall.sbob.cli.SbobCli*",
            "io.mazewall.sbob.cli.internal.CliArgsParser*",
            "io.mazewall.sbob.cli.internal.CliCommandExecutor*",
            "io.mazewall.sbob.cli.internal.SignatureAttacher*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.sbob.cli.SbobCliTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(87)
    mutationThreshold.set(59)
    testStrengthThreshold.set(63)
}
