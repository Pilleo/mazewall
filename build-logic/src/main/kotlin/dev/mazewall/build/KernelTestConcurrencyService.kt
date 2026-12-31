package dev.mazewall.build

import org.gradle.api.services.BuildService
import org.gradle.api.services.BuildServiceParameters

/**
 * Bounds concurrent privileged/kernel [org.gradle.api.tasks.testing.Test] tasks while allowing
 * compilation, packaging, and JaCoCo tasks to utilize all Gradle workers.
 */
abstract class KernelTestConcurrencyService : BuildService<BuildServiceParameters.None>
