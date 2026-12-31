@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.ArgSlot
import dev.mazewall.enforcer.api.ContainmentDiagnostic
import dev.mazewall.enforcer.api.ContainmentViolationDetector
import dev.mazewall.enforcer.api.ContainmentViolationEvidence
import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.enforcer.api.InstallationAssessment
import dev.mazewall.enforcer.api.InstallationProgress
import dev.mazewall.enforcer.api.InstallationScope
import dev.mazewall.enforcer.api.KernelFeatureMatrix
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PolicyArgumentRules
import dev.mazewall.enforcer.api.PolicyMode
import dev.mazewall.enforcer.api.ProcessCgroupLimits
import dev.mazewall.enforcer.api.ProcessLockdown
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.SealedCommandTemplate
import dev.mazewall.enforcer.api.SeccompMode
import dev.mazewall.enforcer.api.YamaPtraceScope
import dev.mazewall.enforcer.api.execution.DomainLimits
import dev.mazewall.enforcer.api.execution.ExecutionDiagnosticState
import dev.mazewall.enforcer.api.execution.ExecutionDiagnostics
import dev.mazewall.enforcer.api.execution.ExecutionGeneration
import dev.mazewall.enforcer.api.execution.InvocationDiagnostics
import dev.mazewall.enforcer.api.execution.InvocationEvidence
import dev.mazewall.enforcer.api.execution.ManagedRuntime
import org.junit.jupiter.api.Test
import java.io.IOException
import java.nio.file.Path
import java.time.Duration
import java.util.regex.Pattern
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ApiMinimalismContractTest {
    @Test
    fun `DomainLimits builder enforces workers and maxAdmissions bounds`() {
        val limits = DomainLimits.workers(2).maxInFlight(8)
        assertEquals(2, limits.workers)
        assertEquals(8, limits.maxAdmissions)
        assertEquals(limits, DomainLimits(2, 8))
        assertEquals(limits.hashCode(), DomainLimits(2, 8).hashCode())
        assertNotEquals(limits, DomainLimits(2, 9))
        assertTrue(limits.toString().contains("DomainLimits"))
        assertFailsWith<IllegalArgumentException> { DomainLimits.workers(0) }
        assertFailsWith<IllegalArgumentException> { DomainLimits.workers(4).maxInFlight(2) }
        assertFailsWith<IllegalArgumentException> { DomainLimits.workers(1).maxInFlight(DomainLimits.MAX_ADMISSIONS_LIMIT + 1) }
    }

    @Test
    fun `ManagedRuntime builder configures timeouts without opening kernel filter`() {
        val builder =
            ManagedRuntime
                .builder(ProcessLockdown.Preset.MAZEWALL)
                .preparationTimeout(Duration.ofSeconds(3))
                .closeTimeout(Duration.ofSeconds(4))
        assertNotNull(builder)
        assertNotNull(
            ManagedRuntime
                .builder(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
                .preparationTimeout(Duration.ofSeconds(2)),
        )
    }

    @Test
    fun `ArgSlot bind validates eagerly and supports value equality`() {
        val choice = ArgSlot.enumChoice("mode", setOf("fast", "safe"))
        val b1 = choice.bind("fast")
        val b2 = choice.bind("fast")
        assertEquals(b1, b2)
        assertEquals(b1.hashCode(), b2.hashCode())
        assertTrue(b1.toString().contains("mode"))
        assertFailsWith<IllegalArgumentException> { choice.bind("nope") }

        val bounded = ArgSlot.boundedInt("count", 1, 10)
        assertEquals("5", bounded.bind(5).rawValue)
        assertFailsWith<IllegalArgumentException> { bounded.bind(99) }

        val token = ArgSlot.token("tok", "[a-z]+", 8)
        assertEquals("abc", token.bind("abc").rawValue)
        assertFailsWith<IllegalArgumentException> { token.bind("toolongvalue") }

        val scoped = ArgSlot.scopedPath("file", Path.of("/tmp"))
        assertEquals("a.txt", scoped.bind("a.txt").rawValue)
        assertFailsWith<IllegalArgumentException> { scoped.bind("") }

        val template =
            SealedCommandTemplate
                .builder(Path.of("/bin/true"))
                .discardStdin()
                .discardStdout()
                .discardStderr()
                .build()
        assertEquals(java.lang.ProcessBuilder.Redirect.DISCARD, template.stdinRedirect)
        assertEquals(java.lang.ProcessBuilder.Redirect.DISCARD, template.stdoutRedirect)
        assertEquals(java.lang.ProcessBuilder.Redirect.DISCARD, template.stderrRedirect)
    }

    @Test
    fun `final value classes implement equals hashCode and toString`() {
        val m1 = KernelFeatureMatrix(true, true, true, 8, false)
        val m2 = KernelFeatureMatrix(true, true, true, 8, false)
        assertEquals(m1, m2)
        assertEquals(m1.hashCode(), m2.hashCode())
        assertTrue(m1.toString().contains("landlockAbiVersion=8"))
        assertTrue(m1.landlockSupported && m1.landlockTsyncSupported)

        val cg1 = ProcessCgroupLimits(Path.of("/sys/fs/cgroup"), 10L, 1024L)
        val cg2 = ProcessCgroupLimits(Path.of("/sys/fs/cgroup"), 10L, 1024L)
        assertEquals(cg1, cg2)
        assertEquals(cg1.hashCode(), cg2.hashCode())
        assertTrue(cg1.toString().contains("pidsMax=10"))

        val rules1 = PolicyArgumentRules(true, true, false)
        val rules2 = PolicyArgumentRules(true, true, false)
        assertEquals(rules1, rules2)
        assertEquals(rules1.hashCode(), rules2.hashCode())
        assertTrue(rules1.toString().contains("PolicyArgumentRules"))

        val prog1 = InstallationProgress(false, true, true, false)
        val prog2 = InstallationProgress(false, true, true, false)
        assertEquals(prog1, prog2)
        assertEquals(prog1.hashCode(), prog2.hashCode())
        assertTrue(prog1.toString().contains("InstallationProgress"))

        val inv1 = InvocationDiagnostics(1, 0, 0, 1, 1)
        val inv2 = InvocationDiagnostics(1, 0, 0, 1, 1)
        assertEquals(inv1, inv2)
        assertEquals(inv1.hashCode(), inv2.hashCode())
        assertTrue(inv1.toString().contains("admitted=1"))

        val ed1 = ExecutionDiagnostics(ExecutionDiagnosticState.READY, ExecutionGeneration.Unavailable, inv1, 1, 0, true)
        val ed2 = ExecutionDiagnostics(ExecutionDiagnosticState.READY, ExecutionGeneration.Unavailable, inv2, 1, 0, true)
        assertEquals(ed1, ed2)
        assertEquals(ed1.hashCode(), ed2.hashCode())
        assertTrue(ed1.toString().contains("READY"))

        val ev1 = InvocationEvidence(7L, null)
        val ev2 = InvocationEvidence(7L, null)
        assertEquals(ev1, ev2)
        assertEquals(ev1.hashCode(), ev2.hashCode())
        assertTrue(ev1.toString().contains("domainGeneration=7"))
        assertNull(InvocationEvidence.current())

        val d1 =
            Platform.Diagnostics(
                osName = "Linux",
                osVersion = "6.8",
                osArch = "amd64",
                isLinux = true,
                isArchitectureSupported = true,
                isNoNewPrivsEnabled = false,
                seccompMode = SeccompMode.Disabled,
                yamaPtraceScope = YamaPtraceScope.Restricted,
                features = m1,
                isContainer = false,
            )
        val d2 =
            Platform.Diagnostics(
                osName = "Linux",
                osVersion = "6.8",
                osArch = "amd64",
                isLinux = true,
                isArchitectureSupported = true,
                isNoNewPrivsEnabled = false,
                seccompMode = SeccompMode.Disabled,
                yamaPtraceScope = YamaPtraceScope.Restricted,
                features = m2,
                isContainer = false,
            )
        assertEquals(d1, d2)
        assertEquals(d1.hashCode(), d2.hashCode())
        assertTrue(d1.toString().contains("Linux"))

        val caps = InstallationAssessment.Capabilities(true, 8, false, false, false, true)
        val a1 = InstallationAssessment(InstallationScope.THREAD, true, Platform.FallbackBehavior.FAIL, rules1, PolicyMode.DENY_LIST, emptyList(), emptyList(), emptyList(), caps)
        val a2 = InstallationAssessment(InstallationScope.THREAD, true, Platform.FallbackBehavior.FAIL, rules2, PolicyMode.DENY_LIST, emptyList(), emptyList(), emptyList(), caps)
        assertEquals(a1, a2)
        assertEquals(a1.hashCode(), a2.hashCode())
        assertTrue(a1.toString().contains("InstallationAssessment"))
        assertEquals(a1, a1.requireInstallable())
    }

    @Test
    fun `ContainmentViolationDetector defaults and diagnostic value methods work`() {
        val defaults = ContainmentViolationDetector.defaults()
        assertNotNull(defaults)
        val custom =
            ContainmentViolationDetector
                .builder()
                .addPhrase("sandbox_blocked")
                .addPattern(Pattern.compile("custom_err_\\d+"))
                .build()
        assertEquals(listOf("sandbox_blocked"), custom.getRegisteredPhrases())
        assertEquals(1, custom.getRegisteredPatterns().size)

        val ex = ContainmentViolationException("denied", errno = 1, evidence = ContainmentViolationEvidence.KERNEL_OBSERVED)
        val diag1 = ContainmentDiagnostic(ex, ContainmentViolationEvidence.KERNEL_OBSERVED, ex)
        val diag2 = ContainmentDiagnostic(ex, ContainmentViolationEvidence.KERNEL_OBSERVED, ex)
        assertEquals(diag1, diag2)
        assertEquals(diag1.hashCode(), diag2.hashCode())
        assertTrue(diag1.toString().contains("KERNEL_OBSERVED"))
        assertEquals(ex, ContainmentViolationDetector.findStructuredViolation(IOException("wrap", ex)))
        assertEquals(ex, ContainmentViolationDetector.defaults().findStructuredViolation(ex))
        assertEquals(ex, ContainmentViolationDetector.defaults().findViolationCause(ex))
        assertFalse(ContainmentViolationDetector.isViolation(IllegalArgumentException("error=22")))
        assertFalse(custom.isKernelObservedViolation(IOException("sandbox_blocked")))
        assertTrue(custom.isViolation(IOException("custom_err_99")))
        assertEquals(1, custom.findViolationRangesList("hit custom_err_42 now").size)
        assertNotNull(
            ContainmentViolationDetector
            .builder()
            .classLoader(null)
            .loadServices(false)
            .build(),
        )
        assertEquals(ex.errnoName, "EPERM")
    }

    @Test
    fun `SealedCommandTemplate builder covers ScopedPath and validation paths`() {
        val dir = java.nio.file.Files
            .createTempDirectory("mz-api-min")
        try {
            val exe = dir.resolve("tool")
            java.nio.file.Files
                .writeString(exe, "#!/bin/sh\n")
            val ro = java.nio.file.Files
                .createDirectory(dir.resolve("ro"))
            val rw = java.nio.file.Files
                .createDirectory(dir.resolve("rw"))
            val slot = ArgSlot.scopedPath("input", ro, writable = false)
            val rwSlot = ArgSlot.scopedPath("output", rw, writable = true)
            val template =
                SealedCommandTemplate
                    .builder(exe)
                    .arg("-x")
                    .args("--a", "b")
                    .arg(slot)
                    .arg(rwSlot)
                    .workingDir(ro)
                    .allowReadOnly(ro)
                    .allowReadWrite(rw)
                    .allowExecutable(exe)
                    .env("APP_MODE", "test")
                    .withoutSystemLibraries()
                    .denyChildProcessFork(true)
                    .redirectErrorStream(true)
                    .maxDuration(Duration.ofSeconds(30))
                    .discardStdin()
                    .discardStdout()
                    .discardStderr()
                    .build()
            assertEquals(setOf("input", "output"), template.slotNames)
            assertTrue(template.denyChildProcessFork)
            assertTrue(template.redirectErrorStream)
            assertFailsWith<IllegalArgumentException> {
                SealedCommandTemplate.builder(exe).allowReadOnly(Path.of("/"))
            }
            assertFailsWith<IllegalArgumentException> {
                SealedCommandTemplate.builder(exe).env("LD_PRELOAD", "/x")
            }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `InProcessDomain currentInvocationEvidence returns null outside worker`() {
        assertNull(
            dev.mazewall.enforcer.api.execution.InProcessDomain
            .currentInvocationEvidence(),
        )
        val ex = ContainmentViolationException("eacces", errno = 13, evidence = ContainmentViolationEvidence.JDK_PERMISSION_DENIAL)
        assertEquals("EACCES", ex.errnoName)
        assertTrue(ContainmentViolationDetector.isViolation(ex))
        assertFalse(ContainmentViolationDetector.isKernelObservedViolation(ex))
        val ex2 = ContainmentViolationException("enosys", errno = 38)
        assertEquals("ENOSYS", ex2.errnoName)
        val ex3 = ContainmentViolationException("einval", errno = 22)
        assertEquals("EINVAL", ex3.errnoName)
        val ex4 = ContainmentViolationException("enoent", errno = 2)
        assertEquals("ENOENT", ex4.errnoName)
        val ex5 = ContainmentViolationException("other", errno = 999)
        assertNull(ex5.errnoName)
        assertNotEquals(
            ProcessCgroupLimits(Path.of("/sys/fs/cgroup"), 10L, 1024L),
            ProcessCgroupLimits(Path.of("/sys/fs/cgroup"), 20L, 1024L),
        )
        assertNotEquals(
            PolicyArgumentRules(true, true, false),
            PolicyArgumentRules(false, true, false),
        )
        assertNotEquals(
            InstallationProgress(false, true, true, false),
            InstallationProgress(true, true, true, false),
        )
        assertNotEquals(
            InvocationDiagnostics(1, 0, 0, 1, 1),
            InvocationDiagnostics(2, 0, 0, 1, 1),
        )
        assertNotEquals(
            KernelFeatureMatrix(true, true, true, 8, false),
            KernelFeatureMatrix(true, true, true, 7, false),
        )
        assertNotEquals(
            InvocationEvidence(7L, null),
            InvocationEvidence(8L, null),
        )
        val m1 = KernelFeatureMatrix(true, true, true, 8, false)
        assertNotEquals(
            ExecutionDiagnostics(ExecutionDiagnosticState.READY, ExecutionGeneration.Unavailable, InvocationDiagnostics(), 1, 0, true),
            ExecutionDiagnostics(ExecutionDiagnosticState.DRAINING, ExecutionGeneration.Unavailable, InvocationDiagnostics(), 1, 0, true),
        )
        assertNotEquals(
            Platform.Diagnostics("Linux", "6.8", "amd64", true, true, false, SeccompMode.Disabled, YamaPtraceScope.Restricted, m1, false),
            Platform.Diagnostics("Linux", "6.9", "amd64", true, true, false, SeccompMode.Disabled, YamaPtraceScope.Restricted, m1, false),
        )
        assertNotEquals(
            ContainmentDiagnostic(ex, ContainmentViolationEvidence.KERNEL_OBSERVED, ex),
            ContainmentDiagnostic(ex, ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ex),
        )
    }

    @Test
    fun `ProcessSandboxBuilder covers MazewallProcess builder overrides`() {
        val builder =
            dev.mazewall.enforcer.api.MazewallProcess
                .builder(Path.of("/bin/true"))
                .workingDir(Path.of("/tmp"))
                .allowReadOnly(Path.of("/tmp"))
                .allowReadWrite(Path.of("/tmp"))
                .allowExecutable(Path.of("/bin/true"))
                .env("K", "V")
                .withoutSystemLibraries()
                .procAccess(dev.mazewall.enforcer.api.ProcAccess.NONE)
                .networkPolicy(dev.mazewall.enforcer.api.ProcessNetworkPolicy.DenyAll)
                .denyChildProcessFork()
                .redirectErrorStream(true)
        val spec = builder.buildSpec()
        assertEquals(Path.of("/tmp"), spec.workingDir)
        assertTrue(spec.denyChildProcessFork)
        assertTrue(spec.redirectErrorStream)
        assertFalse(spec.includeSystemLibraries)
        assertEquals("V", spec.environment["K"])
        val ct =
            ContainmentViolationDetector
                .builder()
                .useDefaults(false)
                .loadServices(false)
                .addPhrase("alpha")
                .addPattern("beta_\\d+")
                .build()
        assertEquals(listOf("alpha"), ct.getRegisteredPhrases())
        assertTrue(ct.isViolation(IOException("alpha")))
        assertTrue(ct.isViolation(IOException("beta_7")))
        assertFalse(ct.isViolation(IOException("gamma")))
        assertEquals(
            ArgSlot.boundedInt("x", 0, 5),
            ArgSlot.boundedInt("x", 0, 5),
        )
        assertNotEquals(
            ArgSlot.boundedInt("x", 0, 5),
            ArgSlot.boundedInt("x", 0, 6),
        )
        assertEquals(
            ArgSlot.enumChoice("e", setOf("a")),
            ArgSlot.enumChoice("e", setOf("a")),
        )
        assertNotEquals(
            ArgSlot.enumChoice("e", setOf("a")),
            ArgSlot.enumChoice("e", setOf("b")),
        )
        assertEquals(
            ArgSlot.token("t", "[a-z]+"),
            ArgSlot.token("t", "[a-z]+"),
        )
        assertEquals(
            ArgSlot.scopedPath("s", Path.of("/tmp")),
            ArgSlot.scopedPath("s", Path.of("/tmp")),
        )
    }

    @Test
    fun `CapturedOutput and detector defaults cover remaining value and validation paths`() {
        val out1 = dev.mazewall.enforcer.api
            .CapturedOutput(0, byteArrayOf(1, 2), byteArrayOf(3), false, true)
        val out2 = dev.mazewall.enforcer.api
            .CapturedOutput(0, byteArrayOf(1, 2), byteArrayOf(3), false, true)
        val out3 = dev.mazewall.enforcer.api
            .CapturedOutput(1, byteArrayOf(1), byteArrayOf(), true, false)
        assertEquals(out1, out2)
        assertEquals(out1.hashCode(), out2.hashCode())
        assertNotEquals(out1, out3)
        assertTrue(out1.toString().contains("exitCode=0"))

        assertFailsWith<IllegalArgumentException> { ProcessCgroupLimits(Path.of("relative"), 1L, 1L) }
        assertFailsWith<IllegalArgumentException> { ProcessCgroupLimits(Path.of("/sys/fs/cgroup"), 0L, null) }
        assertFailsWith<IllegalArgumentException> { ProcessCgroupLimits(Path.of("/sys/fs/cgroup"), null, -1L) }
        assertFailsWith<IllegalArgumentException> { ArgSlot.boundedInt("bad", 10, 1) }
        assertFailsWith<IllegalArgumentException> { ArgSlot.enumChoice("bad", emptySet()) }
        assertFailsWith<IllegalArgumentException> { ArgSlot.token("bad", "", 4) }
        assertFailsWith<IllegalArgumentException> { ArgSlot.token("bad", "a", 0) }
        assertFailsWith<IllegalArgumentException> { ArgSlot.scopedPath("bad", Path.of("relative")) }
        assertFailsWith<IllegalArgumentException> { ArgSlot.scopedPath("bad", Path.of("/")) }
        assertFailsWith<IllegalArgumentException> { DomainLimits(1, 0) }
        assertFailsWith<IllegalArgumentException> { DomainLimits(0, 1) }

        val d = ContainmentViolationDetector.defaults()
        assertTrue(d.isViolation(IOException("Permission denied")))
        assertFalse(d.isKernelObservedViolation(IOException("Permission denied")))
        assertNotNull(d.findViolationCause(IOException("Operation not permitted")))
        assertNull(d.findViolationCause(IOException("unrelated")))
        assertTrue(d.findViolationRangesList("Permission denied and Operation not permitted").size >= 2)
        assertTrue(ContainmentViolationDetector.findViolationRangesList("Permission denied").isNotEmpty())
        assertNotNull(ContainmentViolationDetector.findViolationCause(IOException("Permission denied")))
        assertNull(ContainmentViolationDetector.findStructuredViolation(IOException("Permission denied")))
        assertTrue(ContainmentViolationDetector.defaults().getRegisteredPatterns().isEmpty())
        assertTrue(ContainmentViolationDetector.defaults().getRegisteredPhrases().isEmpty())
        assertNotNull(
            dev.mazewall.enforcer.api.MazewallProcess
                .builder(Path.of("/bin/true"))
                .allowSystemTlsCerts()
                .buildSpec(),
        )
        assertNotNull(
            SealedCommandTemplate
                .builder(Path.of("/bin/true"))
                .allowSystemTlsCerts()
                .procAccess(dev.mazewall.enforcer.api.ProcAccess.NONE)
                .networkPolicy(dev.mazewall.enforcer.api.ProcessNetworkPolicy.DenyAll)
                .build(),
        )
    }
}
