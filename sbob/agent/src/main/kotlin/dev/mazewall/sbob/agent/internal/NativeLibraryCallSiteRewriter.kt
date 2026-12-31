package dev.mazewall.sbob.agent.internal

import java.lang.classfile.ClassFile
import java.lang.classfile.ClassHierarchyResolver
import java.lang.classfile.ClassTransform
import java.lang.classfile.CodeBuilder
import java.lang.classfile.CodeElement
import java.lang.classfile.CodeTransform
import java.lang.classfile.Opcode
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Pure-JDK bytecode rewriter that interposes `NativeLibraryLoadGuard` before native library
 * loading call sites (`System.load*`, `Runtime.load*`, and `SymbolLookup.libraryLookup`) on
 * application/driver classes while preserving `@CallerSensitive` caller frame attribution.
 */
internal object NativeLibraryCallSiteRewriter {
    private val guardDesc: ClassDesc = ClassDesc.of("dev.mazewall.sbob.runtime.NativeLibraryLoadGuard")
    private val systemDesc: ClassDesc = ClassDesc.of("java.lang.System")
    private val runtimeDesc: ClassDesc = ClassDesc.of("java.lang.Runtime")
    private val stringPathGuardType: MethodTypeDesc =
        MethodTypeDesc.of(ConstantDescs.CD_String, ConstantDescs.CD_String)
    private val voidStringType: MethodTypeDesc =
        MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String)
    private val stringIndexOfCharType: MethodTypeDesc =
        MethodTypeDesc.of(ConstantDescs.CD_int, ConstantDescs.CD_int)
    private val nioPathDesc: ClassDesc = ClassDesc.of("java.nio.file.Path")
    private val pathGuardType: MethodTypeDesc = MethodTypeDesc.of(nioPathDesc, nioPathDesc)

    private const val OWNER_SYSTEM = "java/lang/System"
    private const val OWNER_RUNTIME = "java/lang/Runtime"
    private const val OWNER_SYMBOL_LOOKUP = "java/lang/foreign/SymbolLookup"
    private const val DESC_VOID_STRING = "(Ljava/lang/String;)V"
    private const val DESC_LOOKUP_STRING =
        "(Ljava/lang/String;Ljava/lang/foreign/Arena;)Ljava/lang/foreign/SymbolLookup;"
    private const val DESC_LOOKUP_PATH =
        "(Ljava/nio/file/Path;Ljava/lang/foreign/Arena;)Ljava/lang/foreign/SymbolLookup;"

    private enum class CallSiteKind {
        STRING_PATH,
        SYSTEM_LOAD_LIBRARY,
        RUNTIME_LOAD_LIBRARY,
        LOOKUP_STRING_NAME,
        LOOKUP_PATH,
    }

    internal fun rewriteIfNeeded(
        classfileBuffer: ByteArray,
        loader: ClassLoader?,
    ): ByteArray? {
        val cf = ClassFile.of()
        val model = cf.parse(classfileBuffer)
        val hasTargetCalls =
            model.methods().any { method ->
                method.code().orElse(null)?.any { element ->
                    element is InvokeInstruction && classifyInvoke(element) != null
                } == true
            }
        if (!hasTargetCalls) {
            return null
        }

        val baseResolver = ClassHierarchyResolver.defaultResolver()
        val loaderResolver =
            if (loader != null) {
                baseResolver.orElse(ClassHierarchyResolver.ofResourceParsing(loader))
            } else {
                baseResolver
            }
        val safeResolver =
            loaderResolver.orElse { _ ->
                ClassHierarchyResolver.ClassHierarchyInfo.ofClass(ConstantDescs.CD_Object)
            }
        val resolverCf = ClassFile.of(ClassFile.ClassHierarchyResolverOption.of(safeResolver))
        val methodTransform = CodeTransform { builder, element -> rewriteCodeElement(builder, element) }
        return resolverCf.transformClass(model, ClassTransform.transformingMethodBodies(methodTransform))
    }

    private fun rewriteCodeElement(
        builder: CodeBuilder,
        element: CodeElement,
    ) {
        val invoke = element as? InvokeInstruction
        val kind = invoke?.let(::classifyInvoke)
        if (invoke == null || kind == null) {
            builder.accept(element)
            return
        }
        when (kind) {
            CallSiteKind.STRING_PATH -> {
                builder.invokestatic(guardDesc, "guardPath", stringPathGuardType)
                builder.accept(invoke)
            }
            CallSiteKind.SYSTEM_LOAD_LIBRARY, CallSiteKind.RUNTIME_LOAD_LIBRARY -> {
                val loadByName = builder.newLabel()
                val done = builder.newLabel()
                builder.invokestatic(guardDesc, "guardLibraryName", stringPathGuardType)
                builder.dup()
                builder.bipush('/'.code)
                builder.invokevirtual(ConstantDescs.CD_String, "indexOf", stringIndexOfCharType)
                builder.iflt(loadByName)
                if (kind == CallSiteKind.SYSTEM_LOAD_LIBRARY) {
                    builder.invokestatic(systemDesc, "load", voidStringType)
                } else {
                    builder.invokevirtual(runtimeDesc, "load", voidStringType)
                }
                builder.goto_(done)
                builder.labelBinding(loadByName)
                builder.accept(invoke)
                builder.labelBinding(done)
            }
            CallSiteKind.LOOKUP_STRING_NAME -> {
                builder.swap()
                builder.invokestatic(guardDesc, "guardLibraryName", stringPathGuardType)
                builder.swap()
                builder.accept(invoke)
            }
            CallSiteKind.LOOKUP_PATH -> {
                builder.swap()
                builder.invokestatic(guardDesc, "guardPath", pathGuardType)
                builder.swap()
                builder.accept(invoke)
            }
        }
    }

    private fun classifyInvoke(invoke: InvokeInstruction): CallSiteKind? {
        val owner = invoke.owner().asInternalName()
        val name = invoke.name().stringValue()
        val desc = invoke.typeSymbol().descriptorString()
        val opcode = invoke.opcode()
        return when {
            isStaticLoad(opcode, owner, name, desc) -> CallSiteKind.STRING_PATH
            isVirtualLoad(opcode, owner, name, desc) -> CallSiteKind.STRING_PATH
            isStaticLoadLibrary(opcode, owner, name, desc) -> CallSiteKind.SYSTEM_LOAD_LIBRARY
            isVirtualLoadLibrary(opcode, owner, name, desc) -> CallSiteKind.RUNTIME_LOAD_LIBRARY
            isLookupString(opcode, owner, name, desc) -> CallSiteKind.LOOKUP_STRING_NAME
            isLookupPath(opcode, owner, name, desc) -> CallSiteKind.LOOKUP_PATH
            else -> null
        }
    }

    private fun isStaticLoad(
        opcode: Opcode,
        owner: String,
        name: String,
        desc: String,
    ): Boolean = opcode == Opcode.INVOKESTATIC && owner == OWNER_SYSTEM && name == "load" && desc == DESC_VOID_STRING

    private fun isVirtualLoad(
        opcode: Opcode,
        owner: String,
        name: String,
        desc: String,
    ): Boolean = opcode == Opcode.INVOKEVIRTUAL && owner == OWNER_RUNTIME && name == "load" && desc == DESC_VOID_STRING

    private fun isStaticLoadLibrary(
        opcode: Opcode,
        owner: String,
        name: String,
        desc: String,
    ): Boolean = opcode == Opcode.INVOKESTATIC && owner == OWNER_SYSTEM && name == "loadLibrary" && desc == DESC_VOID_STRING

    private fun isVirtualLoadLibrary(
        opcode: Opcode,
        owner: String,
        name: String,
        desc: String,
    ): Boolean = opcode == Opcode.INVOKEVIRTUAL && owner == OWNER_RUNTIME && name == "loadLibrary" && desc == DESC_VOID_STRING

    private fun isLookupString(
        opcode: Opcode,
        owner: String,
        name: String,
        desc: String,
    ): Boolean =
        opcode == Opcode.INVOKESTATIC &&
            owner == OWNER_SYMBOL_LOOKUP &&
            name == "libraryLookup" &&
            desc == DESC_LOOKUP_STRING

    private fun isLookupPath(
        opcode: Opcode,
        owner: String,
        name: String,
        desc: String,
    ): Boolean =
        opcode == Opcode.INVOKESTATIC &&
            owner == OWNER_SYMBOL_LOOKUP &&
            name == "libraryLookup" &&
            desc == DESC_LOOKUP_PATH
}
