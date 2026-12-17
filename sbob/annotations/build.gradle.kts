plugins {
    id("mazewall.java-quality-conventions")
    id("mazewall.publishing-conventions")
}

description = "Zero-dependency CLASS-retention annotations for SBoB static reachability binding"

dependencies {
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}
