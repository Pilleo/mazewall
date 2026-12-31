package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.HierarchyIndex
import dev.mazewall.sbob.core.internal.JdkRuntimeIndex
import dev.mazewall.sbob.core.internal.StaticProxyTupleExtractor
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.CodeElement
import java.lang.classfile.TypeKind
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path

class StaticProxyTupleExtractorMatrixTest {
    private val proxyOwner = "java/lang/reflect/Proxy"
    private val proxyDesc = ClassDesc.ofInternalName(proxyOwner)
    private val classDesc = ClassDesc.ofInternalName("java/lang/Class")
    private val classArrayDesc = ClassDesc.ofDescriptor("[Ljava/lang/Class;")
    private val classLoaderDesc = ClassDesc.ofInternalName("java/lang/ClassLoader")
    private val handlerDesc = ClassDesc.ofInternalName("java/lang/reflect/InvocationHandler")
    private val newProxyMtd =
        MethodTypeDesc.of(ClassDesc.ofInternalName("java/lang/Object"), classLoaderDesc, classArrayDesc, handlerDesc)
    private val getProxyClassMtd = MethodTypeDesc.of(classDesc, classLoaderDesc, classArrayDesc)
    private val ifaceA = "com/acme/IfaceA"
    private val ifaceB = "com/acme/IfaceB"

    private fun buildSingleMethodElements(
        descriptor: String = "()V",
        body: (CodeBuilder) -> Unit,
    ): List<CodeElement> {
        val bytes =
            ClassFile.of().build(ClassDesc.ofInternalName("com/acme/Sample")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody(
                    "run",
                    MethodTypeDesc.ofDescriptor(descriptor),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                    body,
                )
            }
        val model = ClassFile.of().parse(bytes)
        return model
            .methods()
            .single()
            .code()
            .orElseThrow()
            .elementList()
    }

    private fun runExtractor(
        hierarchy: HierarchyIndex,
        elements: List<CodeElement>,
        methodName: String = "getProxyClass",
        owner: String = proxyOwner,
    ): Set<List<String>> {
        val callIndex =
            elements.indexOfLast {
                it is InvokeInstruction && it.name().stringValue() == methodName && it.owner().asInternalName() == owner
            }
        assertTrue(callIndex >= 0, "Expected call to $owner.$methodName")
        val sig =
            MethodSignature(
                owner,
                methodName,
                if (methodName == "newProxyInstance") newProxyMtd.descriptorString() else getProxyClassMtd.descriptorString(),
            )
        val out = linkedSetOf<List<String>>()
        StaticProxyTupleExtractor.collectIfProxyCall(sig, elements, callIndex, hierarchy, out)
        return out
    }

    private fun withHierarchy(
        tmp: Path,
        configure: SyntheticSpringJarBuilder.Spec.() -> Unit = {},
        block: (HierarchyIndex) -> Unit,
    ) {
        val jar = SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("proxy-fixture.jar"), configure)
        JdkRuntimeIndex.open(null).use { jdkIndex ->
            val hierarchy = HierarchyIndex(FatJarUniverse.open(jar), jdkIndex)
            block(hierarchy)
        }
    }

    private fun CodeBuilder.emitSingleClassArray(iface: String) {
        iconst_1()
        anewarray(classDesc)
        dup()
        iconst_0()
        ldc(ClassDesc.ofInternalName(iface))
        aastore()
    }

    private fun CodeBuilder.emitGetProxyClassCall() {
        invokestatic(proxyDesc, "getProxyClass", getProxyClassMtd)
        pop()
        return_()
    }

    private fun CodeBuilder.emitNewProxyCall() {
        invokestatic(proxyDesc, "newProxyInstance", newProxyMtd)
        pop()
        return_()
    }

    @Test
    fun `early returns on non-proxy owner and unknown proxy method`(
        @TempDir tmp: Path,
    ) {
        withHierarchy(tmp) { hierarchy ->
            val elems =
                buildSingleMethodElements { code ->
                    code.aconst_null()
                    code.emitSingleClassArray(ifaceA)
                    code.emitGetProxyClassCall()
                }
            val out = linkedSetOf<List<String>>()
            StaticProxyTupleExtractor.collectIfProxyCall(
                MethodSignature("com/acme/Other", "getProxyClass", getProxyClassMtd.descriptorString()),
                elems,
                0,
                hierarchy,
                out,
            )
            StaticProxyTupleExtractor.collectIfProxyCall(
                MethodSignature(proxyOwner, "isProxyClass", "(Ljava/lang/Class;)Z"),
                elems,
                0,
                hierarchy,
                out,
            )
            assertTrue(out.isEmpty())
        }
    }

    @Test
    fun `handles POP2 DUP_X1 DUP_X2 DUP2 SWAP on narrow and wide values`(
        @TempDir tmp: Path,
    ) {
        withHierarchy(tmp) { hierarchy ->
            val elems =
                buildSingleMethodElements { code ->
                    code.aconst_null()
                    code.emitSingleClassArray(ifaceA)
                    code.lconst_1()
                    code.pop2()
                    code.iconst_1()
                    code.iconst_2()
                    code.pop2()
                    code.iconst_1()
                    code.iconst_2()
                    code.dup_x1()
                    code.pop()
                    code.pop()
                    code.pop()
                    code.iconst_1()
                    code.iconst_2()
                    code.iconst_3()
                    code.dup_x2()
                    code.pop2()
                    code.pop2()
                    code.lconst_0()
                    code.iconst_1()
                    code.dup_x2()
                    code.pop()
                    code.pop2()
                    code.pop()
                    code.lconst_0()
                    code.dup2()
                    code.pop2()
                    code.pop2()
                    code.iconst_1()
                    code.iconst_2()
                    code.dup2()
                    code.pop2()
                    code.pop2()
                    code.iconst_1()
                    code.iconst_2()
                    code.swap()
                    code.pop2()
                    code.emitGetProxyClassCall()
                }
            assertEquals(setOf(listOf(ifaceA)), runExtractor(hierarchy, elems))
        }
    }

    @Test
    fun `handles DUP2_X1 and all four DUP2_X2 forms`(
        @TempDir tmp: Path,
    ) {
        withHierarchy(tmp) { hierarchy ->
            val elems =
                buildSingleMethodElements { code ->
                    code.aconst_null()
                    code.emitSingleClassArray(ifaceA)
                    code.iconst_1()
                    code.lconst_0()
                    code.dup2_x1()
                    code.pop2()
                    code.pop()
                    code.pop2()
                    code.iconst_1()
                    code.iconst_2()
                    code.iconst_3()
                    code.dup2_x1()
                    code.pop2()
                    code.pop()
                    code.pop2()
                    code.lconst_0()
                    code.lconst_1()
                    code.dup2_x2()
                    code.pop2()
                    code.pop2()
                    code.pop2()
                    code.iconst_1()
                    code.iconst_2()
                    code.lconst_1()
                    code.dup2_x2()
                    code.pop2()
                    code.pop2()
                    code.pop2()
                    code.lconst_0()
                    code.iconst_1()
                    code.iconst_2()
                    code.dup2_x2()
                    code.pop2()
                    code.pop2()
                    code.pop2()
                    code.iconst_1()
                    code.iconst_2()
                    code.iconst_3()
                    code.iconst_4()
                    code.dup2_x2()
                    code.pop2()
                    code.pop2()
                    code.pop2()
                    code.emitGetProxyClassCall()
                }
            assertEquals(setOf(listOf(ifaceA)), runExtractor(hierarchy, elems))
        }
    }

    @Test
    fun `handles stepInvoke stepInvokeDynamic stepOperator stepConvert and unknownForDescriptor`(
        @TempDir tmp: Path,
    ) {
        withHierarchy(tmp) { hierarchy ->
            val strDesc = ClassDesc.ofInternalName("java/lang/String")
            val bsm =
                MethodHandleDesc.ofMethod(
                    DirectMethodHandleDesc.Kind.STATIC,
                    ClassDesc.ofInternalName("com/acme/Bsm"),
                    "bootstrap",
                    MethodTypeDesc.ofDescriptor(
                        "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;",
                    ),
                )
            val elems =
                buildSingleMethodElements { code ->
                    code.aconst_null()
                    code.emitSingleClassArray(ifaceA)
                    code.iconst_0()
                    code.invokestatic(strDesc, "valueOf", MethodTypeDesc.of(strDesc, ConstantDescs.CD_int))
                    code.pop()
                    code.lconst_1()
                    code.lconst_0()
                    code.ladd()
                    code.lconst_0()
                    code.lcmp()
                    code.ineg()
                    code.i2l()
                    code.l2d()
                    code.d2i()
                    code.pop()
                    code.invokedynamic(DynamicCallSiteDesc.of(bsm, "call", MethodTypeDesc.ofDescriptor("()J")))
                    code.pop2()
                    code.invokedynamic(DynamicCallSiteDesc.of(bsm, "noop", MethodTypeDesc.ofDescriptor("()V")))
                    code.getstatic(ClassDesc.ofInternalName("com/acme/Holder"), "WIDE", ConstantDescs.CD_long)
                    code.pop2()
                    code.getstatic(ClassDesc.ofInternalName("com/acme/Holder"), "DVAL", ConstantDescs.CD_double)
                    code.pop2()
                    code.aconst_null()
                    code.emitNewProxyCall()
                }
            assertEquals(setOf(listOf(ifaceA)), runExtractor(hierarchy, elems, methodName = "newProxyInstance"))
        }
    }

    @Test
    fun `handles allocations fields instanceof switch monitor branch catch and locals`(
        @TempDir tmp: Path,
    ) {
        withHierarchy(tmp) { hierarchy ->
            val objDesc = ClassDesc.ofInternalName("java/lang/Object")
            val elems =
                buildSingleMethodElements { code ->
                    val after = code.newLabel()
                    val caseLbl = code.newLabel()
                    val handlerLbl = code.newLabel()
                    code.exceptionCatch(caseLbl, after, handlerLbl, ClassDesc.ofInternalName("java/lang/Throwable"))
                    code.aconst_null()
                    code.emitSingleClassArray(ifaceB)
                    code.new_(objDesc)
                    code.pop()
                    code.iconst_2()
                    code.newarray(TypeKind.INT)
                    code.pop()
                    code.iconst_2()
                    code.iconst_3()
                    code.multianewarray(ClassDesc.ofDescriptor("[[I"), 2)
                    code.pop()
                    code.aconst_null()
                    code.getfield(ClassDesc.ofInternalName("com/acme/Holder"), "count", ConstantDescs.CD_int)
                    code.instanceOf(objDesc)
                    code.iconst_1()
                    code.if_icmpeq(after)
                    code.labelBinding(after)
                    code.aconst_null()
                    code.iconst_5()
                    code.putfield(ClassDesc.ofInternalName("com/acme/Holder"), "count", ConstantDescs.CD_int)
                    code.iconst_0()
                    code.tableswitch(
                        0,
                        0,
                        caseLbl,
                        listOf(
                            java.lang.classfile.instruction.SwitchCase
                        .of(0, caseLbl),
                        ),
                    )
                    code.labelBinding(caseLbl)
                    code.aconst_null()
                    code.monitorenter()
                    code.emitGetProxyClassCall()
                    code.labelBinding(handlerLbl)
                    code.athrow()
                }
            assertEquals(setOf(listOf(ifaceB)), runExtractor(hierarchy, elems))
        }
    }

    @Test
    fun `handles clinit static array propagation non-const array index and cartesian overflow`(
        @TempDir tmp: Path,
    ) {
        withHierarchy(tmp, configure = {
            appClass("com/acme/StaticProxies") { cb ->
                cb.withField("IFACES", classArrayDesc, ClassFile.ACC_STATIC or ClassFile.ACC_FINAL)
                cb.withMethodBody("<clinit>", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_STATIC) { code ->
                    code.iconst_2()
                    code.anewarray(classDesc)
                    code.dup()
                    code.iconst_0()
                    code.ldc(ClassDesc.ofInternalName(ifaceA))
                    code.aastore()
                    code.dup()
                    code.iconst_1()
                    code.ldc(ClassDesc.ofInternalName(ifaceB))
                    code.aastore()
                    code.putstatic(ClassDesc.ofInternalName("com/acme/StaticProxies"), "IFACES", classArrayDesc)
                    code.return_()
                }
            }
        }) { hierarchy ->
            val staticElems =
                buildSingleMethodElements { code ->
                    code.aconst_null()
                    code.getstatic(ClassDesc.ofInternalName("com/acme/StaticProxies"), "IFACES", classArrayDesc)
                    code.emitGetProxyClassCall()
                }
            assertEquals(setOf(listOf(ifaceA, ifaceB)), runExtractor(hierarchy, staticElems))

            val nonConstStoreElems =
                buildSingleMethodElements("(I)V") { code ->
                    code.aconst_null()
                    code.iconst_1()
                    code.anewarray(classDesc)
                    code.dup()
                    code.iload(0)
                    code.ldc(ClassDesc.ofInternalName(ifaceA))
                    code.aastore()
                    code.emitGetProxyClassCall()
                }
            assertTrue(runExtractor(hierarchy, nonConstStoreElems).isEmpty())

            val overflowElems =
                buildSingleMethodElements("(I)V") { code ->
                    code.aconst_null()
                    code.getstatic(ClassDesc.ofInternalName("com/acme/StaticProxies"), "IFACES", classArrayDesc)
                    code.iload(0)
                    code.aaload()
                    code.astore(1)
                    code.iconst_5()
                    code.anewarray(classDesc)
                    for (slot in 0 until 5) {
                        code.dup()
                        code.loadConstant(slot)
                        code.aload(1)
                        code.aastore()
                    }
                    code.emitGetProxyClassCall()
                }
            assertTrue(runExtractor(hierarchy, overflowElems).isEmpty())
        }
    }

    @Test
    fun `handles reassigned local slot losing IntConst and non-class array allocation`(
        @TempDir tmp: Path,
    ) {
        withHierarchy(tmp) { hierarchy ->
            val reassignedElems =
                buildSingleMethodElements { code ->
                    code.iconst_1()
                    code.istore(0)
                    code.iconst_2()
                    code.istore(0)
                    code.aconst_null()
                    code.iload(0)
                    code.anewarray(classDesc)
                    code.emitGetProxyClassCall()
                }
            assertTrue(runExtractor(hierarchy, reassignedElems).isEmpty())

            val nonClassArrElems =
                buildSingleMethodElements { code ->
                    code.aconst_null()
                    code.iconst_1()
                    code.anewarray(ClassDesc.ofInternalName("java/lang/String"))
                    code.emitGetProxyClassCall()
                }
            assertTrue(runExtractor(hierarchy, nonClassArrElems).isEmpty())
        }
    }

    @Test
    fun `invalidates reassigned ClassArray locals, non-final or foreign putstatic, and supports transitive clinit chains`(
        @TempDir tmp: Path,
    ) {
        withHierarchy(tmp, configure = {
            appClass("com/acme/BaseProxies") { cb ->
                cb.withField("BASE", classArrayDesc, ClassFile.ACC_STATIC or ClassFile.ACC_FINAL)
                cb.withField("MUTABLE", classArrayDesc, ClassFile.ACC_STATIC)
                cb.withMethodBody("<clinit>", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_STATIC) { code ->
                    code.emitSingleClassArray(ifaceA)
                    code.putstatic(ClassDesc.ofInternalName("com/acme/BaseProxies"), "BASE", classArrayDesc)
                    code.emitSingleClassArray(ifaceB)
                    code.putstatic(ClassDesc.ofInternalName("com/acme/BaseProxies"), "MUTABLE", classArrayDesc)
                    code.return_()
                }
            }
            appClass("com/acme/DerivedProxies") { cb ->
                cb.withField("ALIAS", classArrayDesc, ClassFile.ACC_STATIC or ClassFile.ACC_FINAL)
                cb.withField("OVERWRITTEN", classArrayDesc, ClassFile.ACC_STATIC or ClassFile.ACC_FINAL)
                cb.withMethodBody("<clinit>", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_STATIC) { code ->
                    code.getstatic(ClassDesc.ofInternalName("com/acme/BaseProxies"), "BASE", classArrayDesc)
                    code.putstatic(ClassDesc.ofInternalName("com/acme/DerivedProxies"), "ALIAS", classArrayDesc)
                    code.emitSingleClassArray(ifaceA)
                    code.putstatic(ClassDesc.ofInternalName("com/acme/BaseProxies"), "FAKE", classArrayDesc)
                    code.emitSingleClassArray(ifaceA)
                    code.putstatic(ClassDesc.ofInternalName("com/acme/DerivedProxies"), "OVERWRITTEN", classArrayDesc)
                    code.aconst_null()
                    code.putstatic(ClassDesc.ofInternalName("com/acme/DerivedProxies"), "OVERWRITTEN", classArrayDesc)
                    code.return_()
                }
            }
        }) { hierarchy ->
            val reassignedArr =
                buildSingleMethodElements { code ->
                    code.emitSingleClassArray(ifaceA)
                    code.astore(0)
                    code.aconst_null()
                    code.astore(0)
                    code.aconst_null()
                    code.aload(0)
                    code.emitGetProxyClassCall()
                }
            assertTrue(runExtractor(hierarchy, reassignedArr).isEmpty())

            val transitive =
                buildSingleMethodElements { code ->
                    code.aconst_null()
                    code.getstatic(ClassDesc.ofInternalName("com/acme/DerivedProxies"), "ALIAS", classArrayDesc)
                    code.emitGetProxyClassCall()
                }
            assertEquals(setOf(listOf(ifaceA)), runExtractor(hierarchy, transitive))

            val mutableField =
                buildSingleMethodElements { code ->
                    code.aconst_null()
                    code.getstatic(ClassDesc.ofInternalName("com/acme/BaseProxies"), "MUTABLE", classArrayDesc)
                    code.emitGetProxyClassCall()
                }
            assertTrue(runExtractor(hierarchy, mutableField).isEmpty())

            val overwrittenField =
                buildSingleMethodElements { code ->
                    code.aconst_null()
                    code.getstatic(ClassDesc.ofInternalName("com/acme/DerivedProxies"), "OVERWRITTEN", classArrayDesc)
                    code.emitGetProxyClassCall()
                }
            assertTrue(runExtractor(hierarchy, overwrittenField).isEmpty())

            val foreignField =
                buildSingleMethodElements { code ->
                    code.aconst_null()
                    code.getstatic(ClassDesc.ofInternalName("com/acme/DerivedProxies"), "FAKE", classArrayDesc)
                    code.emitGetProxyClassCall()
                }
            assertTrue(runExtractor(hierarchy, foreignField).isEmpty())

            val dupTuple =
                buildSingleMethodElements { code ->
                    code.aconst_null()
                    code.iconst_2()
                    code.anewarray(classDesc)
                    code.dup()
                    code.iconst_0()
                    code.ldc(ClassDesc.ofInternalName(ifaceA))
                    code.aastore()
                    code.dup()
                    code.iconst_1()
                    code.ldc(ClassDesc.ofInternalName(ifaceA))
                    code.aastore()
                    code.emitGetProxyClassCall()
                }
            assertEquals(setOf(listOf(ifaceA)), runExtractor(hierarchy, dupTuple))
        }
    }
}
