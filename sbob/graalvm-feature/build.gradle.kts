plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    alias(libs.plugins.kotlinPluginSerialization)
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}

val graalHostedApi: SourceSet by sourceSets.creating {
    java.setSrcDirs(listOf("src/graalHostedApi/java"))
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

tasks.withType<Jar>().configureEach {
    manifest {
        attributes("Automatic-Module-Name" to "io.mazewall.sbob.graalvm")
    }
}

sourceSets {
    named("main") {
        compileClasspath += graalHostedApi.output
    }
    named("test") {
        compileClasspath += graalHostedApi.output
        runtimeClasspath += graalHostedApi.output
    }
}

dependencies {
    api(project(":sbob:annotations"))
    api(project(":sbob:schema"))
    api(project(":sbob:core"))
    implementation(libs.kotlinxSerialization)

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.platform.launcher)
}
