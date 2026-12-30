plugins {
    id("mazewall.java-quality-conventions")
    id("mazewall.publishing-conventions")
}

description = "Build-agnostic JSR-269 annotation processor validating Mazewall Portal contracts at javac time"

dependencies {
    implementation(project(":portals:runtime"))
    testImplementation(project(":portals:worker"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.named<JavaCompile>("compileJava") {
    options.compilerArgs.add("-Xlint:-module")
}

base {
    archivesName.set("portals-${project.name}")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "portals-${project.name}"
            from(components["java"])
        }
    }
}
