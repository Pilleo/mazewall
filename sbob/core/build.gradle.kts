import io.mazewall.build.configureJpmsModule

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    alias(libs.plugins.kotlinPluginSerialization)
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

configureJpmsModule("io.mazewall.sbob.core")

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
    api(project(":sbob:annotations"))
    api(project(":sbob:schema"))
    implementation(libs.snakeyaml.engine)
    implementation(libs.kotlinxSerialization)

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.register<JavaExec>("generateJdkSinkCatalog") {
    group = "sbob"
    description = "Derives JDK public OS-boundary sinks from jdk-native-chokepoints.tsv against the target JDK jrt:/ image."
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("io.mazewall.sbob.core.internal.JdkSinkCatalogGeneratorMain")
    args(
        layout.buildDirectory
            .file("generated/jdk-sink-catalog.tsv")
            .get()
            .asFile.absolutePath,
        providers.gradleProperty("targetJdkHome").orElse("").get(),
    )
}
