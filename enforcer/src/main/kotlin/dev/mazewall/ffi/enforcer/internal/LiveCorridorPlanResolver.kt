@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.ffi.enforcer.internal

import dev.mazewall.enforcer.api.execution.LiveCorridorAccess
import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorRoute
import dev.mazewall.enforcer.api.execution.PinnedPlanArtifact
import dev.mazewall.enforcer.api.execution.ReviewedLiveCorridorPlan
import dev.mazewall.enforcer.internal.execution.OwnedDomain
import dev.mazewall.enforcer.internal.execution.OwnedDomainLifecycleOps
import dev.mazewall.enforcer.internal.execution.OwnedInvocation
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.Opcode
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.invoke.MethodType
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.ThreadPoolExecutor
import java.util.jar.Attributes
import java.util.jar.Manifest
import java.util.zip.ZipInputStream

internal data class ResolvedLiveCorridorEnrollment(
    val owners: List<Class<*>>,
    val methods: List<java.lang.reflect.Executable>,
    val corridors: List<List<java.lang.reflect.Executable>>,
    val corridorAccesses: List<LiveCorridorAccess> = corridors.map { LiveCorridorAccess.READ },
)

/**
 * Verifies a [ReviewedLiveCorridorPlan] against pinned JAR SHA-256 digests, `java.base`,
 * forbidden frame rules, and JDK 25 `ClassFile` single-target bridge bytecode, then
 * auto-enrolls the pinned JDK 25 + `:enforcer` worker call tail.
 */
internal object LiveCorridorPlanResolver {
    private const val MAX_JAR_BYTES: Int = 128 * 1024 * 1024
    private const val MAX_CLASSFILE_BYTES: Int = 16 * 1024 * 1024
    private const val MAX_MANIFEST_BYTES: Int = 1024 * 1024
    private const val MR_VERSIONS_PREFIX: String = "META-INF/versions/"
    private const val MANIFEST_ENTRY_NAME: String = "META-INF/MANIFEST.MF"
    private const val MIN_MR_JAR_VERSION: Int = 9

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
        require(artifactsBySha.size == plan.pinnedArtifacts.size) {
            "Duplicate pinned artifact SHA-256 in LiveCorridorPlan"
        }
        val verifiedJarBytesByPath = HashMap<Path, ByteArray>()
        val loadedClasses = HashMap<String, Class<*>>()

        val resolvedCorridors = ArrayList<List<java.lang.reflect.Executable>>(plan.corridors.size)
        val resolvedAccesses = ArrayList<LiveCorridorAccess>(plan.corridors.size)
        val ownerSet = LinkedHashSet<Class<*>>()
        val methodSet = LinkedHashSet<java.lang.reflect.Executable>()

        for (corridor in plan.corridors) {
            val resolvedFrames = ArrayList<java.lang.reflect.Executable>(corridor.frames.size)
            for (frameIndex in corridor.frames.indices) {
                val frame = corridor.frames[frameIndex]
                val cls = loadAndVerifyClass(frame.owner, classLoader, artifactsBySha, verifiedJarBytesByPath, loadedClasses)
                val executable = resolveExecutable(cls, frame, frameIndex)
                if (executable is java.lang.reflect.Method && executable.isBridge) {
                    require(executable.isSynthetic) {
                        "Bridge method must be synthetic in LiveCorridorPlan: $frame"
                    }
                    require(frameIndex > 0) { "Bridge method cannot serve as native boundary: $frame" }
                    verifySingleTargetBridge(
                        cls = cls,
                        bridgeFrame = frame,
                        expectedCallee = corridor.frames[frameIndex - 1],
                        expectedCalleeExecutable = resolvedFrames[frameIndex - 1],
                        classLoader = classLoader,
                        artifactsBySha = artifactsBySha,
                        verifiedJarBytesByPath = verifiedJarBytesByPath,
                        loadedClasses = loadedClasses,
                    )
                } else {
                    require(!executable.isSynthetic) {
                        "Synthetic non-bridge frame forbidden in LiveCorridorPlan: $frame"
                    }
                }
                ownerSet.add(cls)
                methodSet.add(executable)
                resolvedFrames.add(executable)
            }
            require(resolvedFrames.last().declaringClass === implementationClass) {
                "Resolved corridor entry declaring class ${resolvedFrames.last().declaringClass.name} " +
                    "does not match implementation class ${implementationClass.name}"
            }
            resolvedCorridors.add(java.util.List.copyOf(resolvedFrames))
            resolvedAccesses.add(corridor.access)
        }

        ownerSet.add(implementationClass)
        enrollNativeBoundaryBindings(ownerSet, methodSet)
        enrollPinnedWorkerTail(ownerSet, methodSet)
        return ResolvedLiveCorridorEnrollment(
            owners = java.util.List.copyOf(ownerSet),
            methods = java.util.List.copyOf(methodSet),
            corridors = java.util.List.copyOf(resolvedCorridors),
            corridorAccesses = java.util.List.copyOf(resolvedAccesses),
        )
    }

    private fun enrollNativeBoundaryBindings(
        ownerSet: LinkedHashSet<Class<*>>,
        methodSet: LinkedHashSet<java.lang.reflect.Executable>,
    ) {
        for (route in LiveCorridorRoute.entries) {
            val frame = route.boundaryFrame()
            val cls = Class.forName(frame.owner, false, RESOLVER_CLASS_LOADER)
            require(cls.classLoader == null && cls.module === JAVA_BASE_MODULE) {
                "Native boundary class ${frame.owner} loaded from unexpected module ${cls.module.name}"
            }
            ownerSet.add(cls)
            methodSet.add(resolveExecutable(cls, frame, 0))
        }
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
        verifiedJarBytesByPath: MutableMap<Path, ByteArray>,
        loadedClasses: MutableMap<String, Class<*>>,
    ): Class<*> {
        rejectForbiddenOwnerName(owner)
        val cached = loadedClasses[owner]
        if (cached != null) return cached
        val cls =
            try {
                Class.forName(owner, false, classLoader)
            } catch (missing: ClassNotFoundException) {
                throw IllegalArgumentException("Class not found in LiveCorridorPlan: $owner", missing)
            }
        require(!cls.isHidden && !cls.isArray && !cls.isPrimitive) { "Forbidden runtime class kind: $owner" }
        require(
            !java.lang.reflect.Proxy
                .isProxyClass(cls),
        ) { "Proxy class forbidden in LiveCorridorPlan: $owner" }
        verifyClassOrigin(cls, artifactsBySha, verifiedJarBytesByPath)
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
        verifiedJarBytesByPath: MutableMap<Path, ByteArray>,
    ) {
        if (cls.classLoader == null) {
            require(cls.module === JAVA_BASE_MODULE) {
                "Bootstrap class outside java.base forbidden: ${cls.name}"
            }
            return
        }
        val jarPath = resolveJarPath(cls, "class ${cls.name}")
        val jarBytes =
            verifiedJarBytesByPath.getOrPut(jarPath) {
                readBoundedBytes(jarPath, MAX_JAR_BYTES, "pinned JAR $jarPath")
            }
        val actualSha = sha256Bytes(jarBytes)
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

    private fun resolveJarPath(
        cls: Class<*>,
        context: String,
    ): Path {
        val protectionDomain = requireNotNull(cls.protectionDomain) { "Missing ProtectionDomain for $context" }
        val codeSource = requireNotNull(protectionDomain.codeSource) { "Missing CodeSource for $context" }
        val location = requireNotNull(codeSource.location) { "Missing CodeSource location for $context" }
        val jarPath = Path.of(location.toURI()).toRealPath()
        require(Files.isRegularFile(jarPath)) {
            "Pinned artifact must be a regular JAR file for $context: $jarPath"
        }
        return jarPath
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
        expectedCalleeExecutable: java.lang.reflect.Executable,
        classLoader: ClassLoader,
        artifactsBySha: Map<String, PinnedPlanArtifact>,
        verifiedJarBytesByPath: MutableMap<Path, ByteArray>,
        loadedClasses: MutableMap<String, Class<*>>,
    ) {
        val resourcePath = cls.name.replace('.', '/') + ".class"
        val bytes =
            if (cls.classLoader == null) {
                readJavaBaseClassBytes(resourcePath)
            } else {
                val jarPath = resolveJarPath(cls, "bridge verification: ${cls.name}")
                val jarBytes =
                    requireNotNull(verifiedJarBytesByPath[jarPath]) {
                        "Verified JAR bytes missing for bridge verification: $jarPath"
                    }
                readClassBytesFromVerifiedJar(jarBytes, jarPath, resourcePath)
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
        require(targetName == expectedCallee.name && targetDesc == expectedCallee.descriptor) {
            "Single-target bridge $bridgeFrame dispatches to $targetOwner.$targetName$targetDesc instead of $expectedCallee"
        }
        val calleeIsStatic =
            java.lang.reflect.Modifier
                .isStatic(expectedCalleeExecutable.modifiers)
        when (invoke.opcode()) {
            Opcode.INVOKESTATIC -> {
                require(calleeIsStatic) {
                    "Single-target bridge $bridgeFrame uses INVOKESTATIC for non-static callee $expectedCallee"
                }
                require(targetOwner == expectedCallee.owner) {
                    "Single-target bridge $bridgeFrame INVOKESTATIC targets $targetOwner instead of ${expectedCallee.owner}"
                }
            }
            Opcode.INVOKESPECIAL -> {
                require(!calleeIsStatic) {
                    "Single-target bridge $bridgeFrame uses ${invoke.opcode()} for static callee $expectedCallee"
                }
                require(targetOwner == expectedCallee.owner) {
                    "Single-target bridge $bridgeFrame INVOKESPECIAL targets $targetOwner instead of ${expectedCallee.owner}"
                }
            }
            Opcode.INVOKEVIRTUAL,
            Opcode.INVOKEINTERFACE,
            -> {
                require(!calleeIsStatic) {
                    "Single-target bridge $bridgeFrame uses ${invoke.opcode()} for static callee $expectedCallee"
                }
                val targetClass = loadAndVerifyClass(targetOwner, classLoader, artifactsBySha, verifiedJarBytesByPath, loadedClasses)
                val calleeClass = loadAndVerifyClass(expectedCallee.owner, classLoader, artifactsBySha, verifiedJarBytesByPath, loadedClasses)
                require(targetClass.isAssignableFrom(calleeClass)) {
                    "Single-target bridge $bridgeFrame dispatches to $targetOwner which is not a supertype of ${expectedCallee.owner}"
                }
            }
            else -> {
                throw IllegalArgumentException("Unsupported invoke opcode ${invoke.opcode()} in bridge $bridgeFrame")
            }
        }
    }

    private fun readJavaBaseClassBytes(resourcePath: String): ByteArray {
        val jrtFs =
            java.nio.file.FileSystems
                .getFileSystem(URI.create("jrt:/"))
        val path = jrtFs.getPath("/modules/java.base", resourcePath)
        require(Files.isRegularFile(path)) {
            "Cannot read classfile bytes from jrt:/modules/java.base for bridge verification: $resourcePath"
        }
        return readBoundedBytes(path, MAX_CLASSFILE_BYTES, "java.base classfile $resourcePath")
    }

    private fun readClassBytesFromVerifiedJar(
        jarBytes: ByteArray,
        jarPath: Path,
        resourcePath: String,
    ): ByteArray {
        val runtimeFeature = Runtime.version().feature()
        var seenManifest = false
        var isMultiRelease = false
        var baseBytes: ByteArray? = null
        var bestVersion = -1
        var bestVersionBytes: ByteArray? = null
        val seenClassEntries = HashSet<String>()
        ZipInputStream(ByteArrayInputStream(jarBytes)).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                val name = entry.name
                when {
                    name.equals(MANIFEST_ENTRY_NAME, ignoreCase = true) -> {
                        require(!seenManifest) {
                            "Duplicate manifest entry in pinned JAR $jarPath: $name"
                        }
                        seenManifest = true
                        val manifestBytes = readBoundedBytes(zip, MAX_MANIFEST_BYTES, "manifest in $jarPath")
                        val manifest = Manifest(ByteArrayInputStream(manifestBytes))
                        isMultiRelease = manifest.mainAttributes.getValue(Attributes.Name.MULTI_RELEASE)?.toBooleanStrictOrNull() == true
                    }
                    name == resourcePath -> {
                        require(seenClassEntries.add(name)) {
                            "Duplicate classfile entry in pinned JAR $jarPath: $name"
                        }
                        baseBytes = readBoundedBytes(zip, MAX_CLASSFILE_BYTES, "classfile $resourcePath in $jarPath")
                    }
                    name.startsWith(MR_VERSIONS_PREFIX) && name.endsWith("/$resourcePath") -> {
                        require(seenClassEntries.add(name)) {
                            "Duplicate versioned classfile entry in pinned JAR $jarPath: $name"
                        }
                        val versionSegment = name.removePrefix(MR_VERSIONS_PREFIX).removeSuffix("/$resourcePath")
                        val version = versionSegment.toIntOrNull()
                        if (version != null && version in MIN_MR_JAR_VERSION..runtimeFeature && version > bestVersion) {
                            bestVersion = version
                            bestVersionBytes = readBoundedBytes(zip, MAX_CLASSFILE_BYTES, "classfile $name in $jarPath")
                        }
                    }
                }
                zip.closeEntry()
            }
        }
        val selected = if (isMultiRelease && bestVersionBytes != null) bestVersionBytes else baseBytes
        return requireNotNull(selected) {
            "Bridge classfile entry missing from pinned JAR $jarPath: $resourcePath"
        }
    }

    private fun descriptorOf(
        returnType: Class<*>,
        parameterTypes: Array<Class<*>>,
    ): String = MethodType.methodType(returnType, parameterTypes.toList()).toMethodDescriptorString()

    private fun readBoundedBytes(
        path: Path,
        maxBytes: Int,
        label: String,
    ): ByteArray = Files.newInputStream(path).use { input -> readBoundedBytes(input, maxBytes, label) }

    private fun readBoundedBytes(
        input: InputStream,
        maxBytes: Int,
        label: String,
    ): ByteArray {
        val bytes = input.readNBytes(maxBytes + 1)
        require(bytes.size <= maxBytes) { "$label exceeds maximum allowed size of $maxBytes bytes" }
        return bytes
    }

    private fun sha256Bytes(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
}
