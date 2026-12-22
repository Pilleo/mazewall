import io.mazewall.build.BuildPolicy

plugins {
    id("com.autonomousapps.dependency-analysis")
}

group = BuildPolicy.GROUP
version = BuildPolicy.VERSION

dependencyLocking {
    lockAllConfigurations()
    lockMode.set(LockMode.STRICT)
}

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
