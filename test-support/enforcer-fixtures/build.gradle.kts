import io.mazewall.build.grantFriendAccess

plugins {
    id("mazewall.test-support-conventions")
}

grantFriendAccess(setOf("main"), ":platform", ":enforcer", ":test-support:native-fixtures")

dependencies {
    api(project(":enforcer"))
    api(project(":platform"))
    api(project(":test-support:native-fixtures"))
    api(platform(libs.junit.bom))
    api(libs.junit.jupiter.api)
}
