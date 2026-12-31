import dev.mazewall.build.BuildPolicy

group = BuildPolicy.GROUP
version = BuildPolicy.VERSION

dependencyLocking {
    lockAllConfigurations()
    lockMode.set(LockMode.STRICT)
}

val enableBuildHealth =
    providers
        .gradleProperty("enableBuildHealth")
        .map { it.equals("true", ignoreCase = true) }
        .orElse(false)
        .get()
if (enableBuildHealth) {
    apply(plugin = "com.autonomousapps.dependency-analysis")
    afterEvaluate {
        configurations.configureEach {
            val isDagpInternal =
                attributes.keySet().any { it.name == "dagp.internal.artifacts" } ||
                    attributes.getAttribute(org.gradle.api.attributes.Category.CATEGORY_ATTRIBUTE)?.name == "dependency-analysis"
            if (isDagpInternal) {
                resolutionStrategy.deactivateDependencyLocking()
            }
        }
    }
}
