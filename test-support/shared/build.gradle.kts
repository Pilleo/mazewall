import io.mazewall.build.grantFriendAccess

plugins {
    id("mazewall.test-support-conventions")
}

grantFriendAccess(setOf("main"), ":platform")

dependencies {
    api(project(":platform"))
    api(libs.archunit.junit5)
    api(platform(libs.junit.bom))
    api(libs.junit.jupiter.api)
    api(libs.junit.platform.launcher)
}
