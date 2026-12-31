package dev.mazewall

import com.tngtech.archunit.core.domain.JavaClasses
import com.tngtech.archunit.core.domain.JavaModifier
import com.tngtech.archunit.core.importer.ClassFileImporter
import com.tngtech.archunit.core.importer.ImportOption
import dev.mazewall.ffi.internal.RealNativeStackContexts
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.SockFilterSegment
import dev.mazewall.ffi.networking.NativeDescriptorInputStream
import dev.mazewall.platform.engine.LiveMatchArguments
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.syscall.NativeArg
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.foreign.MemorySegment
import java.lang.invoke.MethodHandle

/** Static encapsulation contracts enforced via ArchUnit instead of per-test reflection. */
class PlatformEncapsulationArchitectureTest {
    @Test
    fun `FileDescriptor exposes no public integer constructor`() {
        val fdClass = productionClasses.get(FileDescriptor::class.java)
        val publicIntCtors =
            fdClass.constructors.filter { ctor ->
                JavaModifier.PUBLIC in ctor.modifiers &&
                    ctor.rawParameterTypes.any { it.name == "int" || it.name == "java.lang.Integer" }
            }
        assertTrue(publicIntCtors.isEmpty(), "public FileDescriptor(int) would mint fake Closed tokens")
    }

    @Test
    fun `FdArg constructor is bound to a FileDescriptor not a raw int`() {
        val fdArgClass = productionClasses.get(NativeArg.FdArg::class.java)
        val ctors = fdArgClass.constructors
        assertEquals(1, ctors.size)
        val params = ctors.single().rawParameterTypes
        assertEquals(listOf(FileDescriptor::class.java.name), params.map { it.name })
    }

    @Test
    fun `sock filter exposes typed access without writable filter getters or array factories`() {
        val types = listOf(SockFilterSegment::class.java, SockFilterSegment.Companion::class.java)
        val aliases =
            types
                .flatMap { productionClasses.get(it).methods }
                .filter { method ->
                    JavaModifier.PUBLIC in method.modifiers &&
                        (method.name.startsWith("get") || method.name == "allocateArray") &&
                        (method.rawReturnType.name == MemorySegment::class.java.name || method.rawReturnType.name == ManagedSegment::class.java.name)
                }
        assertEquals(emptyList<String>(), aliases.map { it.name }.sorted())
    }

    @Test
    fun `LiveStackBootstrap declares zero fields`() {
        val bootstrap = productionClasses.get("dev.mazewall.ffi.internal.LiveStackBootstrap")
        assertEquals(0, bootstrap.fields.size)
    }

    @Test
    fun `match argument holders and adapter expose no raw scalar getters or MethodHandles`() {
        val forbiddenNames = setOf("copy", "getPathBits", "getFlagsBits", "getModeBits", "getDirfdBits")
        val holders =
            listOf(
                LiveMatchArguments::class.java,
                LiveMatchArguments.Open0::class.java,
                LiveMatchArguments.Openat0::class.java,
                LiveMatchArguments.PathDigest::class.java,
            )
        for (type in holders) {
            val methods = productionClasses.get(type).methods.map { it.name }
            assertTrue(methods.none { it.startsWith("component") || it in forbiddenNames }, "$type leaked $methods")
        }
        val adapterPublicHandles =
            productionClasses.get(RealNativeStackContexts::class.java).methods.filter { method ->
                JavaModifier.PUBLIC in method.modifiers &&
                    method.rawReturnType.isAssignableTo(MethodHandle::class.java)
            }
        assertEquals(emptyList<String>(), adapterPublicHandles.map { it.name })
    }

    @Test
    fun `NativeDescriptorInputStream preserves expected primary constructor signature`() {
        val streamClass = productionClasses.get(NativeDescriptorInputStream::class.java)
        val expectedParams = listOf(FileDescriptor::class.java.name, NativeArena::class.java.name, String::class.java.name)
        val matching = streamClass.constructors.any { ctor -> ctor.rawParameterTypes.map { it.name } == expectedParams }
        assertTrue(matching, "NativeDescriptorInputStream must retain (FileDescriptor, NativeArena, String) constructor")
    }

    companion object {
        private val productionClasses: JavaClasses =
            ClassFileImporter()
                .withImportOption(ImportOption.DoNotIncludeTests())
                .importPackages(
                    "dev.mazewall.ffi.internal",
                    "dev.mazewall.ffi.memory",
                    "dev.mazewall.ffi.networking",
                    "dev.mazewall.platform.engine",
                    "dev.mazewall.platform.fd",
                    "dev.mazewall.platform.syscall",
                )
    }
}
