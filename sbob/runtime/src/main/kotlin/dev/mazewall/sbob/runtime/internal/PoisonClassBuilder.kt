package dev.mazewall.sbob.runtime.internal

import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Generates deterministic Java 21 (`major 65`) poison bytecode whose `<clinit>` throws
 * [SecurityException] immediately upon first class initialization.
 */
internal object PoisonClassBuilder {
    private const val CLASSFILE_MAJOR_21 = 65
    private val SECURITY_EXCEPTION_DESC: ClassDesc = ClassDesc.of("java.lang.SecurityException")
    private val STRING_CTOR_DESC: MethodTypeDesc = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String)

    fun buildPoisonClassBytes(
        internalClassName: String,
        reason: String,
    ): ByteArray {
        val desc = ClassDesc.ofInternalName(internalClassName)
        return ClassFile.of().build(desc) { cb ->
            cb.withVersion(CLASSFILE_MAJOR_21, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ConstantDescs.CD_Object)
            cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                code.new_(SECURITY_EXCEPTION_DESC)
                code.dup()
                code.ldc(cb.constantPool().stringEntry(reason))
                code.invokespecial(SECURITY_EXCEPTION_DESC, "<init>", STRING_CTOR_DESC)
                code.athrow()
            }
        }
    }
}
