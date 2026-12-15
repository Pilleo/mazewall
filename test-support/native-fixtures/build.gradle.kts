import io.mazewall.build.grantFriendAccess

plugins {
    id("mazewall.test-support-conventions")
}

grantFriendAccess(setOf("main"), ":platform")

dependencies {
    api(project(":platform"))
}
