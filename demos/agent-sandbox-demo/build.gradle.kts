plugins {
    id("mazewall.test-conventions")
    id("mazewall.demo-conventions")
    application
}

application {
    mainClass.set("io.mazewall.demo.agent.AgentDemoKt")
    applicationDefaultJvmArgs = listOf(
        "--enable-native-access=ALL-UNNAMED",
        "-Djdk.lang.Process.launchMechanism=vfork"
    )
}

dependencies {
    implementation(project(":enforcer"))
    implementation(project(":profiler"))
    implementation(project(":platform"))

    // LangChain4j dependencies
    implementation(libs.langchain4j)
    implementation(libs.langchain4j.core)

    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
    testImplementation(kotlin("test"))
}

tasks.named("presentationTest") {
    mustRunAfter(":demos:cli-demo:presentationTest")
}
