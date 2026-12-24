package io.mazewall

import io.mazewall.platform.syscall.ExtraHardeningSyscall
import io.mazewall.platform.syscall.ExtraHardeningSyscallGroups
import io.mazewall.platform.syscall.Syscall
import io.mazewall.platform.syscall.SyscallTaxonomy
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.classfile.ClassFile
import java.lang.classfile.instruction.InvokeInstruction
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.extension
import kotlin.io.path.isRegularFile

/**
 * Exhaustive JDK 25 `java.lang.classfile` witness ensuring:
 * 1. Every production caller of `BpfStaticVerifier.verify` is explicitly registered.
 * 2. Every `Syscall` enum constant is classified by [SyscallTaxonomy.familyOf] and every
 *    `ExtraHardeningSyscall` enum constant is included in [ExtraHardeningSyscallGroups.ALL].
 * 3. Every ioctl constant declared in `NativeConstants` has an explicit Seccomp disposition.
 */
internal class SyscallAndIoctlWitnessTest {
    @Test
    fun `every Seccomp verifier caller, syscall constant, and NativeConstants ioctl is explicitly classified`() {
        val repoRoot = Path.of("").toAbsolutePath().normalize()
        val classFile = ClassFile.of()
        val verifierCallers = sortedSetOf<String>()

        for (module in PRODUCTION_MODULES) {
            for (lang in listOf("kotlin", "java")) {
                val classesDir = repoRoot.resolve("$module/build/classes/$lang/main")
                if (!Files.isDirectory(classesDir)) continue
                Files.walk(classesDir).use { stream ->
                    stream
                        .filter { it.isRegularFile() && it.extension == "class" }
                        .forEach { file ->
                            val model = classFile.parse(file)
                            val fqn = model.thisClass().asInternalName().replace('/', '.')
                            val callsVerifier =
                                model.methods().any { method ->
                                    method
                                        .code()
                                        .map { code ->
                                            code.any { element ->
                                                element is InvokeInstruction &&
                                                    element.owner().asInternalName() == BPF_STATIC_VERIFIER_INTERNAL &&
                                                    element.name().stringValue().let { it == "verify" || it.startsWith("verify$") }
                                            }
                                        }.orElse(false)
                                }
                            if (callsVerifier) {
                                verifierCallers.add(fqn.substringBefore('$'))
                            }
                        }
                }
            }
        }

        assertEquals(
            REGISTERED_BPF_VERIFIER_CALLERS,
            verifierCallers,
            "Production callers of BpfStaticVerifier.verify drifted from SyscallAndIoctlWitnessTest registry",
        )

        verifySyscallEnumCompleteness(repoRoot, classFile)
        verifyIoctlConstantDispositions(repoRoot, classFile)
    }

    private fun verifySyscallEnumCompleteness(
        repoRoot: Path,
        classFile: ClassFile,
    ) {
        val syscallClass = repoRoot.resolve("platform/build/classes/kotlin/main/io/mazewall/platform/syscall/Syscall.class")
        assertTrue(Files.isRegularFile(syscallClass), "Missing compiled Syscall.class")
        val syscallModel = classFile.parse(syscallClass)
        val syscallEnumFields =
            syscallModel
                .fields()
                .filter { (it.flags().flagsMask() and ClassFile.ACC_ENUM) != 0 }
                .map { it.fieldName().stringValue() }
                .toSortedSet()
        assertEquals(Syscall.entries.map { it.name }.toSortedSet(), syscallEnumFields)
        for (syscall in Syscall.entries) {
            SyscallTaxonomy.familyOf(syscall)
        }

        val extraClass = repoRoot.resolve("platform/build/classes/kotlin/main/io/mazewall/platform/syscall/ExtraHardeningSyscall.class")
        assertTrue(Files.isRegularFile(extraClass), "Missing compiled ExtraHardeningSyscall.class")
        val extraModel = classFile.parse(extraClass)
        val extraEnumFields =
            extraModel
                .fields()
                .filter { (it.flags().flagsMask() and ClassFile.ACC_ENUM) != 0 }
                .map { it.fieldName().stringValue() }
                .toSortedSet()
        assertEquals(ExtraHardeningSyscall.entries.map { it.name }.toSortedSet(), extraEnumFields)
        assertEquals(
            ExtraHardeningSyscall.entries.toSet(),
            ExtraHardeningSyscallGroups.ALL.toSet(),
            "Every ExtraHardeningSyscall constant must appear in ExtraHardeningSyscallGroups.ALL",
        )
    }

    private fun verifyIoctlConstantDispositions(
        repoRoot: Path,
        classFile: ClassFile,
    ) {
        val constantsClass = repoRoot.resolve("platform/build/classes/kotlin/main/io/mazewall/ffi/NativeConstants.class")
        assertTrue(Files.isRegularFile(constantsClass), "Missing compiled NativeConstants.class")
        val model = classFile.parse(constantsClass)
        val ioctlFields =
            model
                .fields()
                .map { it.fieldName().stringValue() }
                .filter { name ->
                    name.startsWith("SECCOMP_IOCTL_") ||
                        name.startsWith("FIO") ||
                        name.startsWith("SIOC") ||
                        name == "TCGETS"
                }.toSortedSet()
        val allClassified =
            (ALLOWED_BASE_IOCTLS + ALLOWED_USER_NOTIF_IOCTLS + DENIED_ASYNC_IOCTLS).toSortedSet()
        assertEquals(
            allClassified,
            ioctlFields,
            "NativeConstants ioctl constants drifted from SyscallAndIoctlWitnessTest disposition table",
        )
    }

    private companion object {
        const val BPF_STATIC_VERIFIER_INTERNAL = "io/mazewall/seccomp/BpfStaticVerifier"

        val PRODUCTION_MODULES =
            listOf(
                "platform",
                "enforcer",
                "profiler",
                "portals/runtime",
                "portals/codegen",
                "portals/worker",
                "sbob/annotations",
                "sbob/schema",
                "sbob/core",
                "sbob/graalvm-feature",
                "sbob/cli",
                "sbob/gradle-plugin",
                "sbob/runtime",
                "sbob/agent",
                "sbob/spring-boot",
            )

        val REGISTERED_BPF_VERIFIER_CALLERS: Set<String> =
            sortedSetOf(
                "io.mazewall.enforcer.internal.seccomp.BpfFilter",
                "io.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller",
                "io.mazewall.profiler.internal.engine.SubprocessUserNotifFilter",
                "io.mazewall.seccomp.BpfBuilder",
                "io.mazewall.seccomp.PortalWorkerSeccompComposer",
                "io.mazewall.seccomp.SealedSpawnerSeccompComposer",
                "io.mazewall.seccomp.SubprocessSeccompComposer",
                "io.mazewall.seccomp.UserNotifDaemonSeccompComposer",
            )

        val ALLOWED_BASE_IOCTLS: Set<String> = setOf("TCGETS", "FIONREAD", "FIONBIO", "FIOCLEX")
        val ALLOWED_USER_NOTIF_IOCTLS: Set<String> =
            setOf(
                "SECCOMP_IOCTL_NOTIF_RECV",
                "SECCOMP_IOCTL_NOTIF_SEND",
                "SECCOMP_IOCTL_NOTIF_ID_VALID",
                "SECCOMP_IOCTL_NOTIF_ADDFD",
            )
        val DENIED_ASYNC_IOCTLS: Set<String> = setOf("FIOASYNC", "FIOSETOWN", "SIOCSPGRP")
    }
}
