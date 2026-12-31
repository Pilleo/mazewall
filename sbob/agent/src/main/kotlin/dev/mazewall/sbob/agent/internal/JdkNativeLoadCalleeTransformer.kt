package dev.mazewall.sbob.agent.internal

import java.lang.classfile.ClassElement
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassTransform
import java.lang.classfile.CodeBuilder
import java.lang.classfile.CodeElement
import java.lang.classfile.CodeTransform
import java.lang.classfile.MethodModel
import java.lang.classfile.MethodTransform
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.lang.instrument.ClassFileTransformer
import java.security.ProtectionDomain

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Retransforms JDK native-library loading callees (`java.lang.Runtime.load0`,
 * `java.lang.Runtime.loadLibrary0`, and `java.lang.foreign.SymbolLookup.libraryLookup`) so
 * reflection, `MethodHandle`, and FFM native-load paths cannot bypass [dev.mazewall.sbob.runtime.NativeLibraryLoadGuard].
 */
internal class JdkNativeLoadCalleeTransformer : ClassFileTransformer {
    override fun transform(
        module: Module?,
        loader: ClassLoader?,
        className: String?,
        classBeingRedefined: Class<*>?,
        protectionDomain: ProtectionDomain?,
        classfileBuffer: ByteArray?,
    ): ByteArray? = rewriteIfTarget(className, classfileBuffer)

    override fun transform(
        loader: ClassLoader?,
        className: String?,
        classBeingRedefined: Class<*>?,
        protectionDomain: ProtectionDomain?,
        classfileBuffer: ByteArray?,
    ): ByteArray? = rewriteIfTarget(className, classfileBuffer)

    private fun rewriteIfTarget(
        className: String?,
        classfileBuffer: ByteArray?,
    ): ByteArray? {
        val bytes = classfileBuffer ?: return null
        return when (className) {
            OWNER_RUNTIME -> transformRuntime(bytes)
            OWNER_SYMBOL_LOOKUP -> transformSymbolLookup(bytes)
            else -> null
        }
    }

    private fun transformRuntime(bytes: ByteArray): ByteArray {
        val cf = ClassFile.of()
        val model = cf.parse(bytes)
        return cf.transformClass(
            model,
            ClassTransform { cb, element: ClassElement ->
                if (element is MethodModel) {
                    val name = element.methodName().stringValue()
                    val desc = element.methodTypeSymbol().descriptorString()
                    val mt =
                        when {
                            name == "load0" && desc == DESC_CLASS_STRING_VOID ->
                                prependRuntimeLoadGuard("guardRuntimeLoad", branchToLoad0OnSeparator = false)
                            name == "loadLibrary0" && desc == DESC_CLASS_STRING_VOID ->
                                prependRuntimeLoadGuard("guardRuntimeLoadLibrary", branchToLoad0OnSeparator = true)
                            else -> null
                        }
                    if (mt != null) {
                        cb.transformMethod(element, mt)
                    } else {
                        cb.with(element)
                    }
                } else {
                    cb.with(element)
                }
            },
        )
    }

    private fun transformSymbolLookup(bytes: ByteArray): ByteArray {
        val cf = ClassFile.of()
        val model = cf.parse(bytes)
        return cf.transformClass(
            model,
            ClassTransform { cb, element: ClassElement ->
                if (element is MethodModel) {
                    val name = element.methodName().stringValue()
                    val desc = element.methodTypeSymbol().descriptorString()
                    val mt =
                        when {
                            name == "libraryLookup" && desc == DESC_LOOKUP_STRING ->
                                prependSymbolLookupGuard("guardLibraryName", stringGuardType)
                            name == "libraryLookup" && desc == DESC_LOOKUP_PATH ->
                                prependSymbolLookupGuard("guardPath", pathGuardType)
                            else -> null
                        }
                    if (mt != null) {
                        cb.transformMethod(element, mt)
                    } else {
                        cb.with(element)
                    }
                } else {
                    cb.with(element)
                }
            },
        )
    }

    private fun prependRuntimeLoadGuard(
        guardMethod: String,
        branchToLoad0OnSeparator: Boolean,
    ): MethodTransform =
        MethodTransform.transformingCode(
            object : CodeTransform {
                override fun atStart(builder: CodeBuilder) {
                    builder.aload(1)
                    builder.aload(2)
                    builder.invokestatic(guardDesc, guardMethod, runtimeGuardType)
                    builder.astore(2)
                    if (branchToLoad0OnSeparator) {
                        val continueByName = builder.newLabel()
                        builder.aload(2)
                        builder.getstatic(fileDesc, "separatorChar", ConstantDescs.CD_char)
                        builder.invokevirtual(ConstantDescs.CD_String, "indexOf", stringIndexOfCharType)
                        builder.iflt(continueByName)
                        builder.aload(0)
                        builder.aload(1)
                        builder.aload(2)
                        builder.invokevirtual(runtimeDesc, "load0", runtimeLoad0Type)
                        builder.return_()
                        builder.labelBinding(continueByName)
                    }
                }

                override fun accept(
                    builder: CodeBuilder,
                    element: CodeElement,
                ) {
                    builder.accept(element)
                }
            },
        )

    private fun prependSymbolLookupGuard(
        guardMethod: String,
        guardType: MethodTypeDesc,
    ): MethodTransform =
        MethodTransform.transformingCode(
            object : CodeTransform {
                override fun atStart(builder: CodeBuilder) {
                    builder.aload(0)
                    builder.invokestatic(guardDesc, guardMethod, guardType)
                    builder.astore(0)
                }

                override fun accept(
                    builder: CodeBuilder,
                    element: CodeElement,
                ) {
                    builder.accept(element)
                }
            },
        )

    private companion object {
        const val OWNER_RUNTIME = "java/lang/Runtime"
        const val OWNER_SYMBOL_LOOKUP = "java/lang/foreign/SymbolLookup"
        const val DESC_CLASS_STRING_VOID = "(Ljava/lang/Class;Ljava/lang/String;)V"
        const val DESC_LOOKUP_STRING =
            "(Ljava/lang/String;Ljava/lang/foreign/Arena;)Ljava/lang/foreign/SymbolLookup;"
        const val DESC_LOOKUP_PATH =
            "(Ljava/nio/file/Path;Ljava/lang/foreign/Arena;)Ljava/lang/foreign/SymbolLookup;"

        val guardDesc: ClassDesc = ClassDesc.of("dev.mazewall.sbob.runtime.NativeLibraryLoadGuard")
        val runtimeDesc: ClassDesc = ClassDesc.of("java.lang.Runtime")
        val fileDesc: ClassDesc = ClassDesc.of("java.io.File")
        val nioPathDesc: ClassDesc = ClassDesc.of("java.nio.file.Path")
        val runtimeGuardType: MethodTypeDesc =
            MethodTypeDesc.of(ConstantDescs.CD_String, ConstantDescs.CD_Class, ConstantDescs.CD_String)
        val runtimeLoad0Type: MethodTypeDesc =
            MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_Class, ConstantDescs.CD_String)
        val stringGuardType: MethodTypeDesc =
            MethodTypeDesc.of(ConstantDescs.CD_String, ConstantDescs.CD_String)
        val pathGuardType: MethodTypeDesc =
            MethodTypeDesc.of(nioPathDesc, nioPathDesc)
        val stringIndexOfCharType: MethodTypeDesc =
            MethodTypeDesc.of(ConstantDescs.CD_int, ConstantDescs.CD_int)
    }
}
