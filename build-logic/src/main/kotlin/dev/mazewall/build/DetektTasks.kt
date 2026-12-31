package dev.mazewall.build

/** Shared Detekt test-suite task names used across quality and root conventions. */
val DETEKT_TEST_TASK_NAMES: Set<String> =
    setOf(
        "detektTest",
        "detektIntegrationTest",
        "detektFreshJvmTest",
        "detektConfinedIntegrationTest",
        "detektRootfulContainerTest",
    )
