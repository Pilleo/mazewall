plugins {
    id("mazewall.test-conventions")
    id("mazewall.demo-conventions")
    application
}

application {
    mainClass.set("dev.mazewall.demo.agent.AgentDemoKt")
    applicationDefaultJvmArgs = listOf(
        "--enable-native-access=ALL-UNNAMED",
        "-Djdk.lang.Process.launchMechanism=vfork"
    )
}

val demoLangchain4jVersion = "0.33.0"

dependencies {
    implementation(project(":enforcer"))
    implementation(project(":profiler"))
    implementation(project(":platform"))

    // LangChain4j dependencies
    implementation("dev.langchain4j:langchain4j:$demoLangchain4jVersion")
    implementation("dev.langchain4j:langchain4j-core:$demoLangchain4jVersion")

    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
    testImplementation(kotlin("test"))
}

tasks.named("presentationTest") {
    mustRunAfter(":demos:cli-demo:presentationTest")
}
