package dev.mazewall.enforcer

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ContainedExecutorsStateTest {
    @AfterEach
    fun tearDown() {
        Platform.resetToDefault()
        ContainmentStateRegistry.threadState = ContainerState()
        System.clearProperty("dev.mazewall.fallback")
    }

    @Test
    fun testIsPathSubsetLogic() {
        val mockProvider = object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun hasKernelSeccompSupport(): Boolean = true

            override fun checkSeccompSanity(): dev.mazewall.platform.engine.LinuxNative.SyscallResult<Long, dev.mazewall.platform.engine.LinuxNative.SyscallHandledState.Unhandled> =
                dev.mazewall.platform.engine.LinuxNative.SyscallResult
                .Error(22, -1)
        }
        Platform.setProvider(mockProvider)

        val p1 = WorkerPolicyBuilder.denyList().allowFsRead("/tmp").build()
        val p2 = WorkerPolicyBuilder.denyList().allowFsRead("/").build()

        ContainmentStateRegistry.threadState = ContainmentStateRegistry.threadState.withLandlockPolicy(p1.definition)
        assertFailsWith<IllegalStateException> {
            ContainedExecutors.installOnCurrentThread(p2)
        }
    }

    @ParameterizedTest(name = "os={0}, seccomp={1}, fallback={2} -> reject={3}")
    @MethodSource("unsupportedPlatformFallbacks")
    fun `unsupported platform fallback is fail-closed unless bypass is explicitly selected`(
        osName: String,
        seccompSupported: Boolean,
        fallback: String,
        shouldReject: Boolean,
    ) {
        val mockProvider = object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = osName

            override fun hasKernelSeccompSupport(): Boolean = seccompSupported

            override fun checkSeccompSanity(): dev.mazewall.platform.engine.LinuxNative.SyscallResult<Long, dev.mazewall.platform.engine.LinuxNative.SyscallHandledState.Unhandled> =
                dev.mazewall.platform.engine.LinuxNative.SyscallResult
                .Error(22, -1)
        }
        Platform.setProvider(mockProvider)
        System.setProperty("dev.mazewall.fallback", fallback)

        val failure = runCatching {
            ContainedExecutors.installOnCurrentThread(ProcessPolicyBuilder.denyList().build())
        }.exceptionOrNull()

        if (shouldReject) {
            assertIs<UnsupportedOperationException>(failure)
        } else {
            assertNull(failure)
        }
    }

    @Test
    fun `unsupported-platform fallback receipt reports bypass instead of installation`() {
        Platform.setProvider(
            object : PlatformProvider by RealPlatformProvider {
                override fun getOsName(): String = "Linux"

                override fun hasKernelSeccompSupport(): Boolean = false
            },
        )
        System.setProperty("dev.mazewall.fallback", "SILENT_BYPASS")

        val receipt = ContainedExecutors.installOnCurrentThread(ProcessPolicyBuilder.denyList().build().definition)

        assertEquals(false, receipt.installed)
        assertEquals(false, receipt.landlockApplied)
    }

    @Test
    fun `failed installation fallback receipt reports bypass instead of installation`() {
        Platform.setProvider(
            object : PlatformProvider by RealPlatformProvider {
                override fun getOsName(): String = "Linux"

                override fun hasKernelSeccompSupport(): Boolean = true

                override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(22, -1)
            },
        )
        val existingPolicy = WorkerPolicyBuilder.denyList().allowFsRead("/tmp").build()
        val incompatiblePolicy = WorkerPolicyBuilder.denyList().allowFsRead("/").build()
        ContainmentStateRegistry.threadState = ContainmentStateRegistry.threadState.withLandlockPolicy(existingPolicy.definition)
        System.setProperty("dev.mazewall.fallback", "WARN_AND_BYPASS")

        val receipt = ContainedExecutors.installOnCurrentThread(incompatiblePolicy.definition)

        assertEquals(false, receipt.installed)
        assertEquals(true, receipt.landlockApplied)
    }

    @Test
    fun `test thread-scoped containment disallowed on virtual threads`() {
        val mockProvider = object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun hasKernelSeccompSupport(): Boolean = true

            override fun checkSeccompSanity(): dev.mazewall.platform.engine.LinuxNative.SyscallResult<Long, dev.mazewall.platform.engine.LinuxNative.SyscallHandledState.Unhandled> =
                dev.mazewall.platform.engine.LinuxNative.SyscallResult
                .Error(22, -1)
        }
        Platform.setProvider(mockProvider)

        val policy = WorkerPolicyBuilder.denyList().allowFsRead("/tmp").build()

        // 1. Verify Virtual Thread is rejected
        var virtualException: Throwable? = null
        val vThread = Thread.ofVirtual().start {
            try {
                ContainedExecutors.installOnCurrentThread(policy)
            } catch (t: Throwable) {
                virtualException = t
            }
        }
        vThread.join()
        assertTrue(
            virtualException is IllegalStateException,
            "Installing thread-scoped containment on a Virtual Thread must throw IllegalStateException, got: $virtualException",
        )
    }

    @Test
    fun `repeat install receipt reports active landlock when state already has landlock policy`() {
        Platform.setProvider(
            object : PlatformProvider by RealPlatformProvider {
                override fun getOsName(): String = "Linux"

                override fun hasKernelSeccompSupport(): Boolean = true

                override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(22, -1)
            },
        )
        System.setProperty("dev.mazewall.fallback", "WARN_AND_BYPASS")

        val policyWithLandlock = WorkerPolicyBuilder.denyList().allowFsRead("/tmp").build()
        ContainmentStateRegistry.threadState = ContainmentStateRegistry.threadState.withLandlockPolicy(policyWithLandlock.definition)

        val receipt = ContainedExecutors.installOnCurrentThread(policyWithLandlock.definition)
        assertTrue(receipt.landlockApplied, "Repeat install with unchanged Landlock policy must report landlockApplied=true")

        // Policy with no Landlock on clean state must report landlockApplied=false
        ContainmentStateRegistry.threadState = dev.mazewall.enforcer.state
            .ContainerState()
        val policyWithoutLandlock = ProcessPolicyBuilder.denyList().build()
        val receiptClean = ContainedExecutors.installOnCurrentThread(policyWithoutLandlock.definition)
        assertEquals(false, receiptClean.landlockApplied, "Policy without Landlock on clean state must report landlockApplied=false")
    }

    @Test
    fun `legacy scoping preserves definite denied handler routes`() {
        val handler = object : StacktraceScopingPolicy {
            override val handlers: Map<Syscall, ScopingHandler> = mapOf(Syscall.CONNECT to { _, _, _ -> true })
        }
        val frozen = dev.mazewall.enforcer.internal.execution.FrozenStackScoping
            .Legacy(handler)
        val denied = listOf(
            PolicyDefinition<PolicyScope.ThreadLocalOnly>(syscallActions = mapOf(Syscall.CONNECT to SeccompAction.ACT_ERRNO(NativeConstants.EACCES))),
            PolicyDefinition<PolicyScope.ThreadLocalOnly>(defaultAction = SeccompAction.ACT_ERRNO(NativeConstants.EPERM)),
        )
        for (policy in denied) {
            val actual = ContainedExecutors.augmentForScoping(policy, frozen)
            val expected = policy.syscallActions[Syscall.CONNECT] ?: policy.defaultAction
            assertEquals(expected, actual.syscallActions[Syscall.CONNECT] ?: actual.defaultAction)
            val filter = BpfFilter.build(Arch.AMD64, actual)
            val action = dev.mazewall.platform.seccomp.BpfSimulator
                .simulate(filter.instructions, Syscall.CONNECT.numberFor(Arch.AMD64), Arch.AMD64)
            assertEquals(NativeConstants.SECCOMP_RET_ERRNO or (expected as SeccompAction.ACT_ERRNO).errno, action)
        }
    }

    @Test
    fun `legacy scoping preserves denial kinds and previous non-denial behavior`() {
        val handler = object : StacktraceScopingPolicy {
            override val handlers: Map<Syscall, ScopingHandler> = mapOf(Syscall.CONNECT to { _, _, _ -> true })
        }
        val frozen = dev.mazewall.enforcer.internal.execution.FrozenStackScoping
            .Legacy(handler)
        val denials = listOf(
            SeccompAction.ACT_KILL_PROCESS to NativeConstants.SECCOMP_RET_KILL_PROCESS,
            SeccompAction.ACT_KILL_THREAD to NativeConstants.SECCOMP_RET_KILL_THREAD,
            SeccompAction.ACT_TRAP to NativeConstants.SECCOMP_RET_TRAP,
            SeccompAction.ACT_ERRNO(NativeConstants.EACCES) to (NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EACCES),
        )
        for ((denial, native) in denials) {
            for (explicit in listOf(false, true)) {
            val policy = PolicyDefinition<PolicyScope.ThreadLocalOnly>(
                defaultAction = if (explicit) SeccompAction.ACT_ALLOW else denial,
                syscallActions = if (explicit) mapOf(Syscall.CONNECT to denial) else emptyMap(),
            )
            val actual = ContainedExecutors.augmentForScoping(policy, frozen)
            assertEquals(denial, actual.syscallActions[Syscall.CONNECT] ?: actual.defaultAction)
            val program = BpfFilter.build(Arch.AMD64, actual).instructions
            assertEquals(
                native,
                dev.mazewall.platform.seccomp.BpfSimulator
                .simulate(program, Syscall.CONNECT.numberFor(Arch.AMD64), Arch.AMD64),
            )
            assertEquals(policy.argumentRules, actual.argumentRules)
        }
        }
        for (action in listOf(SeccompAction.ACT_ALLOW, SeccompAction.ACT_NOTIFY)) {
            val policy = PolicyDefinition<PolicyScope.ThreadLocalOnly>(syscallActions = mapOf(Syscall.CONNECT to action))
            assertEquals(SeccompAction.ACT_NOTIFY, ContainedExecutors.augmentForScoping(policy, frozen).syscallActions[Syscall.CONNECT])
        }
        for (action in listOf(SeccompAction.ACT_ALLOW)) {
            val policy = PolicyDefinition<PolicyScope.ThreadLocalOnly>(defaultAction = action)
            assertEquals(SeccompAction.ACT_NOTIFY, ContainedExecutors.augmentForScoping(policy, frozen).syscallActions[Syscall.CONNECT])
        }
        val ordinary = PolicyDefinition<PolicyScope.ThreadLocalOnly>(defaultAction = SeccompAction.ACT_LOG)
        assertEquals(
            ordinary,
            ContainedExecutors.augmentForScoping(
                ordinary,
                dev.mazewall.enforcer.internal.execution.FrozenStackScoping
            .Legacy(DefaultStacktraceScopingPolicy),
            ),
        )
    }

    @Test
    fun `legacy selected log and trace actions reject composition`() {
        val scoping = dev.mazewall.enforcer.internal.execution.FrozenStackScoping.Legacy(
            object : StacktraceScopingPolicy {
                override val handlers: Map<Syscall, ScopingHandler> = mapOf(Syscall.CONNECT to { _, _, _ -> true })
            },
        )
        for (action in listOf(SeccompAction.ACT_LOG, SeccompAction.ACT_TRACE(37))) {
            for (explicit in listOf(false, true)) {
                val policy = PolicyDefinition<PolicyScope.ThreadLocalOnly>(
                    defaultAction = if (explicit) SeccompAction.ACT_ALLOW else action,
                    syscallActions = if (explicit) mapOf(Syscall.CONNECT to action) else emptyMap(),
                )
                assertFailsWith<IllegalArgumentException> { ContainedExecutors.augmentForScoping(policy, scoping) }
            }
        }
    }

    @Test
    fun `selected log refusal precedes effects for supported platform regardless of fallback`() {
        Platform.setProvider(object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun hasKernelSeccompSupport(): Boolean = true
        })
        var reads = 0
        val scoping = object : StacktraceScopingPolicy {
            override val handlers: Map<Syscall, ScopingHandler>
                get() {
                    reads++
                    return mapOf(Syscall.CONNECT to { _, _, _ -> true })
                }
        }
        for (action in listOf(SeccompAction.ACT_LOG, SeccompAction.ACT_TRACE(37))) {
            val policy = PolicyDefinition<PolicyScope.ThreadLocalOnly>(syscallActions = mapOf(Syscall.CONNECT to action))
            for (fallback in listOf("FAIL", "WARN_AND_BYPASS", "SILENT_BYPASS")) {
                System.setProperty("dev.mazewall.fallback", fallback)
                val before = ContainmentStateRegistry.threadState
                assertFailsWith<IllegalArgumentException> { ContainedExecutors.installOnCurrentThread(policy, scoping) }
                assertTrue(before === ContainmentStateRegistry.threadState)
            }
        }
        assertEquals(6, reads)
    }

    @Test
    fun `unsupported platform fallback precedes selected log composition`() {
        Platform.setProvider(object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun hasKernelSeccompSupport(): Boolean = false
        })
        val scoping = object : StacktraceScopingPolicy {
            override val handlers: Map<Syscall, ScopingHandler>
                get() = error("unsupported platform must not inspect handlers")
        }
        for (action in listOf(SeccompAction.ACT_LOG, SeccompAction.ACT_TRACE(37))) {
            val policy = PolicyDefinition<PolicyScope.ThreadLocalOnly>(syscallActions = mapOf(Syscall.CONNECT to action))
            for (fallback in listOf("FAIL", "WARN_AND_BYPASS", "SILENT_BYPASS")) {
                ContainmentStateRegistry.threadState = ContainerState()
                System.setProperty("dev.mazewall.fallback", fallback)
                if (fallback == "FAIL") {
                    assertFailsWith<UnsupportedOperationException> { ContainedExecutors.installOnCurrentThread(policy, scoping) }
                } else {
                    val receipt = ContainedExecutors.installOnCurrentThread(policy, scoping)
                    assertEquals(false, receipt.installed)
                    assertIs<UnsupportedOperationException>(receipt.failure)
                }
            }
        }
    }

    @Test
    fun `supported capture retains original handler after source map mutation`() {
        Platform.setProvider(object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun hasKernelSeccompSupport(): Boolean = true
        })
        val original: ScopingHandler = { _, _, _ -> true }
        val replacement: ScopingHandler = { _, _, _ -> false }
        val mutableHandlers = mutableMapOf(Syscall.CONNECT to original)
        var reads = 0
        val scoping = object : StacktraceScopingPolicy {
            override val handlers: Map<Syscall, ScopingHandler>
                get() {
                    reads++
                    return mutableHandlers
                }
        }
        val policy = PolicyDefinition<PolicyScope.ThreadLocalOnly>()
        val captured = checkNotNull(ContainedExecutors.captureSupportedScoping(policy, scoping, InstallationEnvironment.capture()))
        mutableHandlers[Syscall.CONNECT] = replacement
        mutableHandlers[Syscall.OPEN] = replacement
        assertEquals(1, reads)
        assertEquals(setOf(Syscall.CONNECT), captured.dispatch.handlers.keys)
        assertTrue(captured.dispatch.handlers[Syscall.CONNECT] === original)
    }

    @Test
    fun `inherited audit spawn refusal precedes supported effects and preserves fallback`() {
        val scoping = object : StacktraceScopingPolicy {
            override val handlers: Map<Syscall, ScopingHandler> =
                mapOf(Syscall.EXECVE to { _: Int, _: List<Any>, _: List<StackTraceElement> -> true })
        }
        for (supported in listOf(true, false)) {
            Platform.setProvider(object : PlatformProvider by RealPlatformProvider {
                override fun getOsName(): String = "Linux"

                override fun hasKernelSeccompSupport(): Boolean = supported
            })
            for (action in listOf(SeccompAction.ACT_LOG, SeccompAction.ACT_TRACE(37))) {
                for (fallback in listOf("FAIL", "WARN_AND_BYPASS", "SILENT_BYPASS")) {
                    ContainmentStateRegistry.threadState = ContainerState()
                    System.setProperty("dev.mazewall.fallback", fallback)
                    val policy = PolicyDefinition<PolicyScope.ThreadLocalOnly>(defaultAction = action, syscallActions = mapOf(Syscall.EXECVE to SeccompAction.ACT_NOTIFY))
                    val before = ContainmentStateRegistry.threadState
                    if (supported) {
                        assertFailsWith<IllegalArgumentException> { ContainedExecutors.installOnCurrentThread(policy, scoping) }
                        assertTrue(before === ContainmentStateRegistry.threadState)
                    } else if (fallback == "FAIL") {
                        assertFailsWith<UnsupportedOperationException> { ContainedExecutors.installOnCurrentThread(policy, scoping) }
                    } else {
                        val receipt = ContainedExecutors.installOnCurrentThread(policy, scoping)
                        assertEquals(false, receipt.installed)
                        assertIs<UnsupportedOperationException>(receipt.failure)
                    }
                }
            }
        }
    }

    @Test
    fun `stacktrace scoping rejects EXECVE and EXECVEAT upfront directing to MazewallProcess`() {
        Platform.setProvider(object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun hasKernelSeccompSupport(): Boolean = true
        })
        val policy = PolicyDefinition<PolicyScope.ThreadLocalOnly>(defaultAction = SeccompAction.ACT_ALLOW)
        val env = InstallationEnvironment.capture()
        for (syscall in listOf(Syscall.EXECVE, Syscall.EXECVEAT)) {
            val scoping = object : StacktraceScopingPolicy {
                override val handlers = mapOf(syscall to { _: Int, _: List<Any>, _: List<StackTraceElement> -> true })
            }
            val ex = assertFailsWith<IllegalArgumentException> {
                ContainedExecutors.captureSupportedScoping(policy, scoping, env)
            }
            assertTrue(ex.message!!.contains(syscall.name), "Expected $syscall in message: ${ex.message}")
            assertTrue(ex.message!!.contains("MazewallProcess"), "Expected MazewallProcess guidance in message: ${ex.message}")
            assertTrue(ex.message!!.contains("SealedProcessSpawner"), "Expected SealedProcessSpawner guidance in message: ${ex.message}")
            val installerEx = assertFailsWith<IllegalArgumentException> {
                dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller
                    .installSupervisedFilterForThread(policy, scoping)
            }
            assertTrue(installerEx.message!!.contains("MazewallProcess"), "Expected MazewallProcess guidance in message: ${installerEx.message}")
        }
    }

    @Test
    fun `filter planner keeps full policy when state is empty and computes delta when applied`() {
        val policy = PolicyDefinition<PolicyScope.ThreadLocalOnly>(
            defaultAction = SeccompAction.ACT_LOG,
            syscallActions = mapOf(Syscall.EXECVE to SeccompAction.ACT_NOTIFY, Syscall.CLONE to SeccompAction.ACT_ALLOW),
        )
        val state = ContainerState()
        val plan = dev.mazewall.enforcer.engine.FilterInstallationPlanner
            .calculateNewFilter(policy, state)
        assertEquals(policy, plan.toInstall)
        val alreadyApplied = ContainerState(
            defaultAction = SeccompAction.ACT_LOG,
            syscallActions = mapOf(Syscall.EXECVE to SeccompAction.ACT_NOTIFY, Syscall.CLONE to SeccompAction.ACT_ALLOW),
            allowsMmapExec = false,
            allowsNonThreadClone = false,
            allowsUnsafePrctl = false,
        )
        val noFilter = dev.mazewall.enforcer.engine.FilterInstallationPlanner
            .calculateNewFilter(policy, alreadyApplied)
        assertEquals(false, noFilter.needsNewFilter)
        val delta = dev.mazewall.enforcer.engine.FilterInstallationPlanner
            .calculateNewFilter(policy, alreadyApplied.copy(syscallActions = emptyMap()))
        assertEquals(true, delta.needsNewFilter)
        assertEquals(SeccompAction.ACT_ALLOW, delta.toInstall.defaultAction)
    }

    @Test
    fun `prepared spawn policy retains checked action snapshot`() {
        val actions = mutableMapOf<Syscall, SeccompAction>(Syscall.EXECVE to SeccompAction.ACT_NOTIFY)
        val policy = PolicyDefinition<PolicyScope.ThreadLocalOnly>(syscallActions = actions)
        val captured = dev.mazewall.enforcer.internal.supervisor.CapturedScopingPolicy
            .capture(DefaultStacktraceScopingPolicy)
        val prepared = checkNotNull(ContainedExecutors.prepareSpawnPolicy(policy, captured))
        actions[Syscall.EXECVE] = SeccompAction.ACT_ALLOW
        assertEquals(SeccompAction.ACT_NOTIFY, prepared.syscallActions[Syscall.EXECVE])
    }

    @Test
    fun `compiled sandbox accepts both process-wide and thread-local definitions`() {
        val threadLocalSandbox: dev.mazewall.enforcer.api.CompiledSandbox<PolicyScope.ThreadLocalOnly> =
            WorkerPolicyBuilder
                .denyList()
                .allowFsRead("/tmp")
                .build()
                .definition
                .compile(Arch.current())
        val processWideSandbox: dev.mazewall.enforcer.api.CompiledSandbox<PolicyScope.ProcessWideSafe> =
            ProcessPolicyBuilder
                .denyList()
                .build()
                .definition
                .compile(Arch.current())

        val list = listOf<dev.mazewall.enforcer.api.CompiledSandbox<*>>(threadLocalSandbox, processWideSandbox)
        assertEquals(2, list.size)
    }

    @Test
    fun `nested Landlock subset checks enforce TCP ports and execute path narrowing`() {
        val tcp443And80 =
            WorkerPolicyBuilder
                .denyList()
                .allowFsRead("/tmp")
                .allowTcpConnectPorts(80, 443)
                .build()
        val tcp443 = WorkerPolicyBuilder
            .denyList()
            .allowFsRead("/tmp")
            .allowTcpConnectPorts(443)
            .build()
        val tcp8080 = WorkerPolicyBuilder
            .denyList()
            .allowFsRead("/tmp")
            .allowTcpConnectPorts(8080)
            .build()
        val tcpUnrestricted = WorkerPolicyBuilder.denyList().allowFsRead("/tmp").build()
        val execSh =
            WorkerPolicyBuilder
                .denyList()
                .allowFsRead("/tmp")
                .allowFsExecute("/bin/sh")
                .build()

        assertTrue(isLandlockPolicySubset(tcpUnrestricted.definition, tcp443.definition) { _, _ -> true })
        assertTrue(isLandlockPolicySubset(tcp443And80.definition, tcp443.definition) { _, _ -> true })
        assertTrue(!isLandlockPolicySubset(tcp443.definition, tcp443And80.definition) { _, _ -> true })
        assertTrue(!isLandlockPolicySubset(tcp443.definition, tcp8080.definition) { _, _ -> true })
        assertTrue(!isLandlockPolicySubset(tcp443.definition, tcpUnrestricted.definition) { _, _ -> true })
        assertTrue(!isLandlockPolicySubset(tcpUnrestricted.definition, execSh.definition) { parent, child -> parent.containsAll(child) })
        assertTrue(
            isLandlockPolicyDifferent(
                tcpUnrestricted.definition,
                WorkerPolicyBuilder
            .denyList()
            .allowFsRead("/tmp")
            .allowTcpConnectPorts(443)
            .build()
            .definition,
            ),
        )
        assertTrue(
            isLandlockPolicyDifferent(
                WorkerPolicyBuilder
                    .denyList()
                    .allowFsRead("/tmp")
                    .build()
                    .definition,
                WorkerPolicyBuilder
                    .denyList()
                    .allowFsRead("/tmp")
                    .allowFsExecute("/bin/sh")
                    .build()
                    .definition,
            ),
        )
        val blockedConnect =
            WorkerPolicyBuilder
                .denyList()
                .allowFsRead("/tmp")
                .block(Syscall.CONNECT)
                .build()
                .definition
        assertTrue(isLandlockPolicySubset(tcp443.definition, blockedConnect) { _, _ -> true })
        assertTrue(!isLandlockPolicySubset(blockedConnect, tcp443.definition) { _, _ -> true })
    }

    companion object {
        @JvmStatic
        fun unsupportedPlatformFallbacks(): Stream<Arguments> =
            Stream.of(
            Arguments.of("Linux", false, "FAIL", true),
            Arguments.of("Linux", false, "SILENT_BYPASS", false),
            Arguments.of("Linux", false, "WARN_AND_BYPASS", false),
            Arguments.of("macOS", false, "FAIL", true),
            Arguments.of("macOS", false, "SILENT_BYPASS", false),
            Arguments.of("macOS", false, "WARN_AND_BYPASS", false),
        )
    }
}
