import dev.mazewall.build.BuildPolicy
import dev.mazewall.build.configureJvmRelease

plugins {
    id("mazewall.java-quality-conventions")
    id("mazewall.publishing-conventions")
}

configureJvmRelease(BuildPolicy.COMPAT_JAVA_RELEASE)

description = "Zero-dependency CLASS-retention annotations for SBoB static reachability binding"

dependencies {
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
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
