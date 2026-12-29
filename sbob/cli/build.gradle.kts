
plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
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
    implementation(project(":sbob:graalvm-feature"))

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.platform.launcher)
}
