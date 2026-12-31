package dev.mazewall.build

import org.gradle.api.Project
import org.gradle.api.tasks.compile.JavaCompile
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile
import java.lang.management.ManagementFactory

object BuildPolicy {
    const val GROUP = "dev.mazewall"
    const val VERSION = "0.1.0-SNAPSHOT"
    const val TOOLCHAIN_VERSION = 25
    const val RELEASE_VERSION = 25
    const val COMPAT_JAVA_RELEASE: Int = 17
    const val DEFAULT_TEST_HEAP = "256m"
    const val DEFAULT_TEST_MIN_HEAP = "128m"
    const val DEFAULT_TEST_FORKS = "1"

    fun hostMemoryGiB(): Long {
        val osBean = ManagementFactory.getOperatingSystemMXBean()
        if (osBean is com.sun.management.OperatingSystemMXBean) {
            return osBean.totalMemorySize / (1024L * 1024L * 1024L)
        }
        return 8L
    }

    fun adaptiveUnitTestForks(
        isCi: Boolean,
        cpus: Int,
        totalMemGiB: Long,
    ): Int =
        if (isCi) {
            if (cpus >= 8 && totalMemGiB >= 16L) 2 else 1
        } else {
            minOf(cpus / 4, (totalMemGiB / 16L).toInt()).coerceIn(1, 4)
        }

    fun adaptiveFreshJvmForks(
        isCi: Boolean,
        cpus: Int,
        totalMemGiB: Long,
    ): Int =
        if (isCi) {
            if (cpus >= 4 && totalMemGiB >= 12L) 2 else 1
        } else {
            minOf(cpus / 4, (totalMemGiB / 16L).toInt()).coerceIn(1, 2)
        }

    fun adaptiveTestHeap(
        isCi: Boolean,
        totalMemGiB: Long,
    ): String =
        when {
            isCi -> if (totalMemGiB >= 12L) "768m" else DEFAULT_TEST_HEAP
            totalMemGiB < 24L -> DEFAULT_TEST_HEAP
            totalMemGiB < 32L -> "512m"
            else -> "768m"
        }

    fun adaptiveEnforcerUnitTestForks(
        isCi: Boolean,
        cpus: Int,
        totalMemGiB: Long,
    ): Int =
        if (isCi) {
            if (cpus >= 4 && totalMemGiB >= 12L) 2 else 1
        } else {
            adaptiveUnitTestForks(isCi = false, cpus = cpus, totalMemGiB = totalMemGiB)
        }

    fun adaptiveKernelTestSlots(cpus: Int): Int = if (cpus >= 8) 2 else 1

    fun resolveFreshJvmForks(
        overrideProperty: String?,
        isCi: Boolean,
        cpus: Int,
        totalMemGiB: Long,
    ): Int {
        val parsed = overrideProperty?.trim()?.takeIf { it.isNotEmpty() }?.toIntOrNull()
        return parsed?.coerceAtLeast(1) ?: adaptiveFreshJvmForks(isCi, cpus, totalMemGiB)
    }

    fun adaptiveProbeParallelism(
        isCi: Boolean,
        cpus: Int,
    ): Int = if (isCi) (if (cpus >= 8) 2 else 1) else (cpus / 3).coerceIn(2, 4)
}

fun Project.configureJvmRelease(release: Int) {
    tasks.withType(JavaCompile::class.java).configureEach {
        options.release.set(release)
    }
    plugins.withId("org.jetbrains.kotlin.jvm") {
        tasks.withType(KotlinCompile::class.java).configureEach {
            compilerOptions {
                jvmTarget.set(JvmTarget.fromTarget(release.toString()))
            }
        }
    }
}
