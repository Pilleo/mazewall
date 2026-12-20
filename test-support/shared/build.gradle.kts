plugins {
    id("mazewall.test-support-conventions")
}

dependencies {
    api(project(":platform"))
    api(libs.archunit.junit6)
    api(platform(libs.junit.bom))
    api(libs.junit.jupiter.api)
    api(libs.junit.platform.launcher)
}
