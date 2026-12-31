plugins {
    id("mazewall.java-quality-conventions")
    id("mazewall.publishing-conventions")
}

java {
    toolchain.languageVersion.set(JavaLanguageVersion.of(25))
}

dependencies {
    api(platform(libs.spring.boot4.bom))
    api(project(":integrations:spring:mazewall-spring-boot"))
    api("org.springframework.boot:spring-boot-starter")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}

tasks.named<Jar>("jar") {
    manifest {
        attributes("Automatic-Module-Name" to "dev.mazewall.spring.boot.starter")
    }
}
