import io.mazewall.build.configureJpmsModule
import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
    alias(libs.plugins.kotlinPluginSerialization)
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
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

configureJpmsModule("io.mazewall.sbob.schema")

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

dependencies {
    implementation(libs.snakeyaml.engine)
    api(libs.kotlinxSerialization)

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.platform.launcher)
}

pitest {
    targetClasses.set(
        setOf(
            "io.mazewall.sbob.schema.RuntimeProfileCodec*",
            "io.mazewall.sbob.schema.SbobPatternRenderer*",
            "io.mazewall.sbob.schema.SbobWaivers*",
            "io.mazewall.sbob.schema.Sha256*",
            "io.mazewall.sbob.schema.internal.RuntimeProfileDecoder*",
            "io.mazewall.sbob.schema.internal.RuntimeProfileEncoder*",
            "io.mazewall.sbob.schema.internal.YamlSupport*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.sbob.schema.SchemaCodecAndModelTest",
            "io.mazewall.sbob.schema.SchemaEdgeCasesTest",
            "io.mazewall.sbob.schema.WaiverPatternTest",
            "io.mazewall.sbob.schema.SbobBundleManifestTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(93)
    mutationThreshold.set(60)
    testStrengthThreshold.set(68)
}
