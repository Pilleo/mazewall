@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.ffi.enforcer.internal

import io.mazewall.enforcer.api.execution.LiveCorridorFrame
import io.mazewall.enforcer.api.execution.PinnedPlanArtifact
import io.mazewall.enforcer.api.execution.ReviewedLiveCorridorPlan
import io.mazewall.enforcer.internal.execution.OwnedDomain
import io.mazewall.enforcer.internal.execution.OwnedDomainLifecycleOps
import io.mazewall.enforcer.internal.execution.OwnedInvocation
import java.lang.classfile.ClassFile
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.invoke.MethodType
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.ThreadPoolExecutor

internal data class ResolvedLiveCorridorEnrollment(
    val owners: List<Class<*>>,
    val methods: List<java.lang.reflect.Executable>,
    val corridors: List<List<java.lang.reflect.Executable>>,
)

/**
 * Verifies a [ReviewedLiveCorridorPlan] against pinned JAR SHA-256 digests, `java.base`,
 * forbidden frame rules, and JDK 25 `ClassFile` single-target bridge bytecode, then
 * auto-enrolls the pinned JDK 25 + `:enforcer` worker call tail.
 */
internal object LiveCorridorPlanResolver {
    private val FORBIDDEN_OWNER_PREFIXES =
        listOf(
            "java.lang.invoke.",
            "java.lang.reflect.",
            "jdk.internal.reflect.",
            "java.lang.foreign.",
            "jdk.internal.foreign.",
            "jdk.internal.loader.",
        )

    private val FORBIDDEN_EXACT_OWNERS =
        setOf(
            "sun.misc.Unsafe",
            "jdk.internal.misc.Unsafe",
        )

    private val FORBIDDEN_CLASSLOADER_METHODS =
        setOf("loadClass", "findClass", "defineClass")

    private val FORBIDDEN_CLASS_METHODS =
        setOf("forName", "newInstance")

    private val PINNED_WORKER_TAIL_CLASSES =
        listOf(
            Thread::class.java.name,
            ThreadPoolExecutor::class.java.name,
            "${ThreadPoolExecutor::class.java.name}\$Worker",
            FutureTask::class.java.name,
            "${Executors::class.java.name}\$RunnableAdapter",
            OwnedDomain::class.java.name,
            "${OwnedDomain::class.java.name}\$WorkerRunnable",
            OwnedDomainLifecycleOps::class.java.name,
            OwnedInvocation::class.java.name,
        )

    private val JAVA_BASE_MODULE: Module = Any::class.java.module
    private val ENFORCER_MODULE: Module = LiveCorridorPlanResolver::class.java.module
    private val RESOLVER_CLASS_LOADER: ClassLoader =
        LiveCorridorPlanResolver::class.java.classLoader ?: ClassLoader.getSystemClassLoader()

    internal fun workerTailClassNames(): List<String> = PINNED_WORKER_TAIL_CLASSES

    internal fun resolve(
        reviewed: ReviewedLiveCorridorPlan,
        implementationClass: Class<*>,
        classLoader: ClassLoader = implementationClass.classLoader ?: ClassLoader.getSystemClassLoader(),
    ): ResolvedLiveCorridorEnrollment {
        val plan = reviewed.plan
        require(plan.entry.owner == implementationClass.name) {
            "Plan entry owner ${plan.entry.owner} does not match implementation class ${implementationClass.name}"
        }
        val artifactsBySha = plan.pinnedArtifacts.associateBy { it.sha256 }
        val shaCache = HashMap<Path, String>()
        val loadedClasses = HashMap<String, Class<*>>()

        val resolvedCorridors = ArrayList<List<java.lang.reflect.Executable>>(plan.corridors.size)
        val ownerSet = LinkedHashSet<Class<*>>()
        val methodSet = LinkedHashSet<java.lang.reflect.Executable>()

        for (corridor in plan.corridors) {
            val resolvedFrames = ArrayList<java.lang.reflect.Executable>(corridor.frames.size)
            for (frameIndex in corridor.frames.indices) {
                val frame = corridor.frames[frameIndex]
                val cls = loadAndVerifyClass(frame.owner, classLoader, artifactsBySha, shaCache, loadedClasses)
                val executable = resolveExecutable(cls, frame, frameIndex)
                if (executable is java.lang.reflect.Method && executable.isBridge) {
                    require(frameIndex > 0) { "Bridge method cannot serve as native boundary: $frame" }
                    verifySingleTargetBridge(cls, frame, corridor.frames[frameIndex - 1], classLoader)
                } else {
                    require(!executable.isSynthetic) {
                        "Synthetic non-bridge frame forbidden in LiveCorridorPlan: $frame"
                    }
                }
                ownerSet.add(cls)
                methodSet.add(executable)
                resolvedFrames.add(executable)
            }
            resolvedCorridors.add(java.util.List.copyOf(resolvedFrames))
        }

        ownerSet.add(implementationClass)
        enrollPinnedWorkerTail(ownerSet, methodSet)
        return ResolvedLiveCorridorEnrollment(
            owners = java.util.List.copyOf(ownerSet),
            methods = java.util.List.copyOf(methodSet),
            corridors = java.util.List.copyOf(resolvedCorridors),
        )
    }

    private fun enrollPinnedWorkerTail(
        ownerSet: LinkedHashSet<Class<*>>,
        methodSet: LinkedHashSet<java.lang.reflect.Executable>,
    ) {
        for (className in PINNED_WORKER_TAIL_CLASSES) {
            val cls = Class.forName(className, false, RESOLVER_CLASS_LOADER)
            require(cls.module === JAVA_BASE_MODULE || cls.module === ENFORCER_MODULE) {
                "Pinned worker tail class $className loaded from unexpected module ${cls.module.name}"
            }
            ownerSet.add(cls)
            cls.declaredMethods.forEach(methodSet::add)
            cls.declaredConstructors.forEach(methodSet::add)
        }
    }

    private fun loadAndVerifyClass(
        owner: String,
        classLoader: ClassLoader,
        artifactsBySha: Map<String, PinnedPlanArtifact>,
        shaCache: MutableMap<Path, String>,
        loadedClasses: MutableMap<String, Class<*>>,
    ): Class<*> {
        rejectForbiddenOwnerName(owner)
        val cached = loadedClasses[owner]
        if (cached != null) return cached
        val cls = Class.forName(owner, false, classLoader)
        require(!cls.isHidden && !cls.isArray && !cls.isPrimitive) { "Forbidden runtime class kind: $owner" }
        require(
            !java.lang.reflect.Proxy
                .isProxyClass(cls),
        ) { "Proxy class forbidden in LiveCorridorPlan: $owner" }
        verifyClassOrigin(cls, artifactsBySha, shaCache)
        loadedClasses[owner] = cls
        return cls
    }

    private fun rejectForbiddenOwnerName(owner: String) {
        require('/' !in owner && "\$\$Lambda" !in owner && "\$Proxy" !in owner) {
            "Hidden, lambda, or proxy class forbidden in LiveCorridorPlan: $owner"
        }
        require(owner !in FORBIDDEN_EXACT_OWNERS && FORBIDDEN_OWNER_PREFIXES.none { owner.startsWith(it) }) {
            "Forbidden frame owner package or class: $owner"
        }
    }

    private fun verifyClassOrigin(
        cls: Class<*>,
        artifactsBySha: Map<String, PinnedPlanArtifact>,
        shaCache: MutableMap<Path, String>,
    ) {
        if (cls.classLoader == null) {
            require(cls.module === JAVA_BASE_MODULE) {
                "Bootstrap class outside java.base forbidden: ${cls.name}"
            }
            return
        }
        val protectionDomain = requireNotNull(cls.protectionDomain) { "Missing ProtectionDomain for class ${cls.name}" }
        val codeSource = requireNotNull(protectionDomain.codeSource) { "Missing CodeSource for class ${cls.name}" }
        val location = requireNotNull(codeSource.location) { "Missing CodeSource location for class ${cls.name}" }
        val jarPath = Path.of(location.toURI()).toRealPath()
        require(Files.isRegularFile(jarPath)) {
            "Pinned artifact must be a regular JAR file for class ${cls.name}: $jarPath"
        }
        val actualSha = shaCache.getOrPut(jarPath) { sha256File(jarPath) }
        val pinned =
            requireNotNull(artifactsBySha[actualSha]) {
                "Unpinned artifact SHA-256 for class ${cls.name}: $jarPath"
            }
        val expectedPath = pinned.canonicalPath
        if (expectedPath != null) {
            val resolvedExpected =
                try {
                    Path.of(expectedPath).toRealPath()
                } catch (missing: java.io.IOException) {
                    throw IllegalArgumentException("Pinned artifact path unavailable for class ${cls.name}: $expectedPath", missing)
                }
            require(resolvedExpected == jarPath) {
                "Pinned artifact path mismatch for class ${cls.name}: $jarPath != $expectedPath"
            }
        }
    }

    private fun resolveExecutable(
        cls: Class<*>,
        frame: LiveCorridorFrame,
        frameIndex: Int,
    ): java.lang.reflect.Executable {
        require(frame.name != "<clinit>") { "Class initializer <clinit> forbidden in LiveCorridorPlan: $frame" }
        rejectForbiddenReflectionMethod(cls, frame.name)
        val candidates: List<java.lang.reflect.Executable> =
            if (frame.name == "<init>") {
                cls.declaredConstructors.filter { ctor ->
                    descriptorOf(Void.TYPE, ctor.parameterTypes) == frame.descriptor
                }
            } else {
                cls.declaredMethods.filter { method ->
                    method.name == frame.name && descriptorOf(method.returnType, method.parameterTypes) == frame.descriptor
                }
            }
        val executable =
            candidates.singleOrNull()
                ?: throw IllegalArgumentException("Method not uniquely found for frame $frame")
        require(
            !java.lang.reflect.Modifier
                .isAbstract(executable.modifiers),
        ) {
            "Abstract method forbidden in LiveCorridorPlan: $frame"
        }
        if (frameIndex != 0) {
            require(
                !java.lang.reflect.Modifier
                    .isNative(executable.modifiers),
            ) {
                "Non-boundary native method forbidden in LiveCorridorPlan: $frame"
            }
        } else {
            require(
                java.lang.reflect.Modifier
                    .isNative(executable.modifiers),
            ) {
                "Boundary frame must be native: $frame"
            }
        }
        return executable
    }

    private fun rejectForbiddenReflectionMethod(
        cls: Class<*>,
        methodName: String,
    ) {
        require(!(ClassLoader::class.java.isAssignableFrom(cls) && methodName in FORBIDDEN_CLASSLOADER_METHODS)) {
            "ClassLoader method forbidden in LiveCorridorPlan: ${cls.name}.$methodName"
        }
        require(!(cls === Class::class.java && methodName in FORBIDDEN_CLASS_METHODS)) {
            "Reflective Class method forbidden in LiveCorridorPlan: ${cls.name}.$methodName"
        }
    }

    private fun verifySingleTargetBridge(
        cls: Class<*>,
        bridgeFrame: LiveCorridorFrame,
        expectedCallee: LiveCorridorFrame,
        classLoader: ClassLoader,
    ) {
        val resourcePath = cls.name.replace('.', '/') + ".class"
        val bytes =
            if (cls.classLoader == null) {
                val stream =
                    requireNotNull(ClassLoader.getSystemResourceAsStream(resourcePath)) {
                        "Cannot read classfile bytes for bridge verification: ${cls.name}"
                    }
                stream.use { it.readAllBytes() }
            } else {
                val protectionDomain =
                    requireNotNull(cls.protectionDomain) {
                        "Missing ProtectionDomain for bridge verification: ${cls.name}"
                    }
                val codeSource =
                    requireNotNull(protectionDomain.codeSource) {
                        "Missing CodeSource for bridge verification: ${cls.name}"
                    }
                val location =
                    requireNotNull(codeSource.location) {
                        "Missing CodeSource location for bridge verification: ${cls.name}"
                    }
                val jarPath = Path.of(location.toURI()).toRealPath()
                java.util.jar.JarFile(jarPath.toFile()).use { jar ->
                    val entry =
                        requireNotNull(jar.getJarEntry(resourcePath)) {
                            "Bridge classfile entry missing from pinned JAR $jarPath: $resourcePath"
                        }
                    jar.getInputStream(entry).use { it.readAllBytes() }
                }
            }
        val classModel = ClassFile.of().parse(bytes)
        val methodModel =
            requireNotNull(
                classModel.methods().singleOrNull { model ->
                    model.methodName().stringValue() == bridgeFrame.name &&
                        model.methodType().stringValue() == bridgeFrame.descriptor
                },
            ) { "Bridge method missing from classfile: $bridgeFrame" }
        val code =
            requireNotNull(methodModel.code().orElse(null)) {
                "Bridge method has no bytecode: $bridgeFrame"
            }
        val elements = code.elementList()
        require(elements.none { it is InvokeDynamicInstruction }) {
            "Bridge method must not contain invokedynamic: $bridgeFrame"
        }
        val invokes = elements.filterIsInstance<InvokeInstruction>()
        require(invokes.size == 1) {
            "Bridge method must contain exactly one invoke instruction (found ${invokes.size}): $bridgeFrame"
        }
        val invoke = invokes.single()
        val targetOwner = invoke.owner().asInternalName().replace('/', '.')
        val targetName = invoke.name().stringValue()
        val targetDesc = invoke.type().stringValue()
        val targetMatches =
            targetName == expectedCallee.name &&
                targetDesc == expectedCallee.descriptor &&
                isSameOrSupertype(targetOwner, expectedCallee.owner, classLoader)
        require(targetMatches) {
            "Single-target bridge $bridgeFrame dispatches to $targetOwner.$targetName$targetDesc instead of $expectedCallee"
        }
    }

    private fun isSameOrSupertype(
        targetOwner: String,
        calleeOwner: String,
        classLoader: ClassLoader,
    ): Boolean {
        if (targetOwner == calleeOwner) return true
        val targetClass = Class.forName(targetOwner, false, classLoader)
        val calleeClass = Class.forName(calleeOwner, false, classLoader)
        return targetClass.isAssignableFrom(calleeClass)
    }

    private fun descriptorOf(
        returnType: Class<*>,
        parameterTypes: Array<Class<*>>,
    ): String = MethodType.methodType(returnType, parameterTypes.toList()).toMethodDescriptorString()

    private fun sha256File(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path).use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }
}
