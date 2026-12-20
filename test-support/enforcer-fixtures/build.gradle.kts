plugins {
    id("mazewall.test-support-conventions")
}

dependencies {
    api(project(":enforcer"))
    api(project(":platform"))
    api(project(":test-support:native-fixtures"))
    api(platform(libs.junit.bom))
    api(libs.junit.jupiter.api)
}
