package io.mazewall.sbob.graalvm.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.graalvm.SvmCFunctionSinkCatalog
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobWaivers
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.CodeElement
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.time.LocalDate
import java.time.ZoneOffset

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Internal OpenJDK 25 + SubstrateVM `@CFunction` sink and native-method soundness inspector
 * for GraalVM Path B `PointsToUniverseExtractor`.
 */
internal object GraalBytecodeSinkLookup {
    private const val OPEN_OPTION_LOOKBACK = 20

    private val jdkMethodEffects: Map<String, Set<JvmEffect>> =
        linkedMapOf(
            "java/lang/ProcessBuilder#start()Ljava/lang/Process;" to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
            "java/lang/ProcessBuilder#startPipeline(Ljava/util/List;)Ljava/util/List;" to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
            "java/lang/Runtime#exec(Ljava/lang/String;)Ljava/lang/Process;" to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
            "java/lang/Runtime#exec([Ljava/lang/String;)Ljava/lang/Process;" to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
            "java/net/ServerSocket#<init>(I)V" to setOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
            "java/net/ServerSocket#bind(Ljava/net/SocketAddress;)V" to setOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
            "java/nio/channels/ServerSocketChannel#bind(Ljava/net/SocketAddress;)Ljava/nio/channels/ServerSocketChannel;" to
                setOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
            "java/net/ServerSocket#accept()Ljava/net/Socket;" to setOf(JvmEffect.JVM_EFFECT_NET_ACCEPT),
            "java/nio/channels/ServerSocketChannel#accept()Ljava/nio/channels/SocketChannel;" to
                setOf(JvmEffect.JVM_EFFECT_NET_ACCEPT),
            "java/net/Socket#<init>(Ljava/lang/String;I)V" to setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
            "java/net/Socket#connect(Ljava/net/SocketAddress;)V" to setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
            "java/nio/channels/SocketChannel#open(Ljava/net/SocketAddress;)Ljava/nio/channels/SocketChannel;" to
                setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
            "java/nio/channels/SocketChannel#connect(Ljava/net/SocketAddress;)Z" to setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
            "java/net/DatagramSocket#<init>()V" to setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM),
            "java/net/DatagramSocket#send(Ljava/net/DatagramPacket;)V" to setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM),
            "java/net/UnixDomainSocketAddress#of(Ljava/lang/String;)Ljava/net/UnixDomainSocketAddress;" to
                setOf(JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET),
            "java/io/FileInputStream#<init>(Ljava/lang/String;)V" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "java/io/FileInputStream#<init>(Ljava/io/File;)V" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "java/nio/file/Files#readAllBytes(Ljava/nio/file/Path;)[B" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "java/nio/file/Files#newInputStream(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/InputStream;" to
                setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "java/io/FileOutputStream#<init>(Ljava/lang/String;)V" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "java/io/FileOutputStream#<init>(Ljava/io/File;)V" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "java/nio/file/Files#write(Ljava/nio/file/Path;[B[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;" to
                setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "java/nio/file/Files#writeString(Ljava/nio/file/Path;Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;" to
                setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "java/nio/file/Files#delete(Ljava/nio/file/Path;)V" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "java/nio/file/Files#deleteIfExists(Ljava/nio/file/Path;)Z" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "java/lang/System#load(Ljava/lang/String;)V" to setOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
            "java/lang/System#loadLibrary(Ljava/lang/String;)V" to setOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
            "java/lang/foreign/SymbolLookup#libraryLookup(Ljava/lang/String;Ljava/lang/foreign/Arena;)Ljava/lang/foreign/SymbolLookup;" to
                setOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
            "com/sun/tools/attach/VirtualMachine#attach(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;" to
                setOf(JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX),
        )

    private val configurableOpenMethods = setOf(
        "java/nio/file/Files#newByteChannel(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/SeekableByteChannel;",
        "java/nio/channels/FileChannel#open(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;",
    )

    private val jniEpollEffects = setOf(
        JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
        JvmEffect.JVM_EFFECT_NET_ACCEPT,
        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
        JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
        JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
        JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
    )

    private val jniUringEffects = jniEpollEffects + JvmEffect.JVM_EFFECT_IO_URING

    fun inspectInvokedMethod(
        sig: MethodSignature,
        isNative: Boolean,
        classModelCache: MutableMap<String, ClassModel>,
        universe: ClasspathUniverse?,
        waivers: SbobWaivers,
    ): Set<JvmEffect> {
        val effects = sortedSetOf<JvmEffect>()
        val svm = SvmCFunctionSinkCatalog.resolve(sig.owner, sig.name)
        if (svm.matched) {
            effects.addAll(svm.effects)
        }
        val jniBuiltin = builtinJniForClass(sig.owner)
        if (jniBuiltin.isNotEmpty()) {
            effects.addAll(jniBuiltin)
        }
        jdkMethodEffects[sig.toString()]?.let(effects::addAll)

        val model = loadClassModel(sig.owner, classModelCache, universe)
        val methodModel = model?.methods()?.firstOrNull { m ->
            m.methodName().equalsString(sig.name) && m.methodTypeSymbol().descriptorString() == sig.descriptor
        }
        val hasNativeFlag = isNative || ((methodModel?.flags()?.flagsMask() ?: 0) and ClassFile.ACC_NATIVE) != 0
        if (hasNativeFlag && !isJdkOrSvmOwner(sig.owner) && !svm.matched && jniBuiltin.isEmpty()) {
            val nativeWaiver = waivers.waivers.firstOrNull {
                it.escapeKind == EscapeKind.JNI_NATIVE_SUMMARY && it.caller == sig.toString()
            } ?: throw SbobFailureException(
                ExitCode.ERR_UNMODELED_NATIVE_METHOD,
                "Unmodeled native method reachable in GraalVM points-to graph: $sig",
            )
            effects.addAll(nativeWaiver.declaredEffects)
        }

        val code = methodModel?.code()?.orElse(null)
        if (code != null) {
            scanCodeElements(sig, code.elementList(), waivers, effects)
        }
        return effects
    }

    fun validateWaiverDates(
        waivers: SbobWaivers,
        referenceDate: LocalDate?,
    ): LocalDate {
        val evalDate = referenceDate ?: LocalDate.now(ZoneOffset.UTC)
        for (waiver in waivers.waivers) {
            if (waiver.isExpiredOn(evalDate)) {
                val exp = waiver.expiresOnUtc.orEmpty()
                throw SbobFailureException(
                    ExitCode.ERR_EXPIRED_WAIVER,
                    "Waiver '${waiver.id}' for '${waiver.caller}' expired on $exp (ref date: $evalDate)",
                )
            }
        }
        return evalDate
    }

    private fun scanCodeElements(
        caller: MethodSignature,
        elements: List<CodeElement>,
        waivers: SbobWaivers,
        outEffects: MutableSet<JvmEffect>,
    ) {
        for (idx in elements.indices) {
            val invoke = elements[idx] as? InvokeInstruction ?: continue
            val owner = invoke.owner().asInternalName()
            val name = invoke.name().stringValue()
            val desc = invoke.typeSymbol().descriptorString()
            val callee = MethodSignature(owner, name, desc)

            val svm = SvmCFunctionSinkCatalog.resolve(owner, name)
            if (svm.matched) {
                outEffects.addAll(svm.effects)
            }
            outEffects.addAll(builtinJniForClass(owner))
            val key = callee.toString()
            jdkMethodEffects[key]?.let(outEffects::addAll)
            if (key in configurableOpenMethods) {
                outEffects.addAll(classifyChannelOptions(elements, idx))
            }
            if (owner == "java/lang/foreign/Linker" && name == "downcallHandle") {
                val ffiWaiver = waivers.waivers.firstOrNull {
                    it.escapeKind == EscapeKind.FFI_DOWNCALL && it.caller == caller.toString()
                } ?: throw SbobFailureException(
                    ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                    "Unwaived FFI downcallHandle in GraalVM points-to graph: $caller",
                )
                outEffects.addAll(ffiWaiver.declaredEffects)
            }
        }
    }

    private fun classifyChannelOptions(
        elements: List<CodeElement>,
        callIndex: Int,
    ): Set<JvmEffect> {
        val windowStart = maxOf(0, callIndex - OPEN_OPTION_LOOKBACK)
        var sawWriteOption = false
        var sawReadOption = false
        for (i in windowStart until callIndex) {
            val el = elements[i]
            if (el is FieldInstruction && el.owner().asInternalName() == "java/nio/file/StandardOpenOption") {
                if (el.name().stringValue() == "READ") {
                    sawReadOption = true
                } else {
                    sawWriteOption = true
                }
            }
        }
        return if (sawReadOption && !sawWriteOption) {
            setOf(JvmEffect.JVM_EFFECT_FS_READ)
        } else {
            setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
    }

    private fun loadClassModel(
        internalName: String,
        cache: MutableMap<String, ClassModel>,
        universe: ClasspathUniverse?,
    ): ClassModel? {
        cache[internalName]?.let { return it }
        val bytes = universe?.findClassBytes(internalName) ?: return null
        return ClassFile.of().parse(bytes).also { cache[internalName] = it }
    }

    private fun builtinJniForClass(owner: String): Set<JvmEffect> =
        when {
            owner.startsWith("io/netty/channel/uring/") -> jniUringEffects
            owner.startsWith("io/netty/channel/epoll/") -> jniEpollEffects
            else -> emptySet()
        }

    private fun isJdkOrSvmOwner(owner: String): Boolean =
        owner.startsWith("java/") ||
            owner.startsWith("javax/") ||
            owner.startsWith("jdk/") ||
            owner.startsWith("sun/") ||
            owner.startsWith("com/sun/") ||
            owner.startsWith("com/oracle/svm/") ||
            owner.startsWith("org/graalvm/")
}
