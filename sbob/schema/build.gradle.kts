import dev.mazewall.build.configureJpmsModule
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

configureJpmsModule("dev.mazewall.sbob.schema")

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
            "dev.mazewall.sbob.schema.SbobWaivers*",
            "dev.mazewall.sbob.schema.Sha256*",
            "dev.mazewall.sbob.schema.internal.RuntimeProfileDecoder*",
            "dev.mazewall.sbob.schema.internal.YamlSupport*",
        ),
    )
    targetTests.set(
        setOf(
            "dev.mazewall.sbob.schema.SchemaCodecAndModelTest",
            "dev.mazewall.sbob.schema.SchemaEdgeCasesTest",
            "dev.mazewall.sbob.schema.WaiverPatternTest",
            "dev.mazewall.sbob.schema.SbobBundleManifestTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(94)
    mutationThreshold.set(71)
    testStrengthThreshold.set(84)
}
