plugins {
    id("mazewall.java-quality-conventions")
    id("mazewall.publishing-conventions")
}

description = "Zero-reflection compile-time Micronaut DI bridge for SBoB Stage K1 ratchet and @SbobScope enclave interception"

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

tasks.named<Jar>("jar") {
    manifest {
        attributes("Automatic-Module-Name" to "dev.mazewall.sbob.micronaut")
    }
}

dependencies {
    api(project(":sbob:annotations"))
    api(project(":sbob:runtime"))
    api(project(":sbob:agent"))
    api(platform(libs.micronaut.bom))
    api("io.micronaut:micronaut-inject")
    api("io.micronaut:micronaut-aop")
    api("io.micronaut:micronaut-runtime")

    compileOnly("io.micronaut:micronaut-core-processor")
    compileOnly("io.micronaut:micronaut-inject-java")

    annotationProcessor(platform(libs.micronaut.bom))
    annotationProcessor("io.micronaut:micronaut-inject-java")

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation("io.micronaut:micronaut-inject-java")
    testRuntimeOnly(libs.junit.platform.launcher)
    testAnnotationProcessor(platform(libs.micronaut.bom))
    testAnnotationProcessor("io.micronaut:micronaut-inject-java")
    testAnnotationProcessor(sourceSets.main.get().output)
}
