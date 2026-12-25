import org.gradle.api.tasks.bundling.Jar

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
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
    abiValidation {
        filters {
            exclude {
                byNames.add("io.mazewall.sbob.adapters.internal.**")
            }
        }
    }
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

tasks.named<Jar>("jar") {
    manifest {
        attributes("Automatic-Module-Name" to "io.mazewall.sbob.adapters")
    }
}

dependencies {
    api(project(":sbob:core"))

    testImplementation(platform(libs.junit.bom))
    testImplementation(project(":test-support:shared"))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.platform.launcher)
}
