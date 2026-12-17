package io.mazewall.sbob.core

import java.io.ByteArrayOutputStream
import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationElement
import java.lang.classfile.AnnotationValue
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.attribute.RuntimeInvisibleAnnotationsAttribute
import java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.CRC32
import java.util.zip.ZipEntry

/**
 * Offline test helper synthesizing Spring Boot 4 AOT Fat JARs, nested dependency JARs,
 * and exploded directories using OpenJDK 25 `java.lang.classfile`.
 */
object SyntheticSpringJarBuilder {
    const val DEFAULT_START_CLASS = "com/acme/orders/OrderApplication"
    const val JAR_LAUNCHER = "org.springframework.boot.loader.launch.JarLauncher"

    class Spec(
        var mainClass: String = JAR_LAUNCHER,
        var springBootVersion: String = "4.2.0",
        var startClass: String? = DEFAULT_START_CLASS,
        var includeAotInitializer: Boolean = true,
        var includeLoaderClass: Boolean = true,
    ) {
        val appClasses = linkedMapOf<String, ByteArray>()
        val libJars = linkedMapOf<String, MutableMap<String, ByteArray>>()
        val extraEntries = linkedMapOf<String, ByteArray>()

        fun appClass(
            internalName: String,
            majorVersion: Int = 69,
            superClass: String = "java/lang/Object",
            classAnnotations: List<Annotation> = emptyList(),
            block: (ClassBuilder) -> Unit = {},
        ) {
            appClasses["$internalName.class"] =
                buildClass(internalName, majorVersion, superClass, classAnnotations, block)
        }

        fun libClass(
            jarName: String,
            internalName: String,
            majorVersion: Int = 65,
            superClass: String = "java/lang/Object",
            classAnnotations: List<Annotation> = emptyList(),
            block: (ClassBuilder) -> Unit = {},
        ) {
            val jarMap = libJars.computeIfAbsent(jarName) { linkedMapOf() }
            jarMap["$internalName.class"] =
                buildClass(internalName, majorVersion, superClass, classAnnotations, block)
        }

        /** Adds a raw entry (manifest, `META-INF/versions` overlay, native library) to nested library [jarName]. */
        fun libEntry(
            jarName: String,
            entryPath: String,
            bytes: ByteArray,
        ) {
            libJars.computeIfAbsent(jarName) { linkedMapOf() }[entryPath] = bytes
        }

        fun resource(
            entryPath: String,
            content: String,
        ) {
            extraEntries[entryPath] = content.toByteArray(StandardCharsets.UTF_8)
        }

        fun rawEntry(
            entryPath: String,
            bytes: ByteArray,
        ) {
            extraEntries[entryPath] = bytes
        }
    }

    fun buildFatJar(
        outputJar: Path,
        configure: Spec.() -> Unit,
    ): Path {
        val spec = Spec().apply(configure)
        ensureDefaultSpringRoots(spec)
        val entries = linkedMapOf<String, ByteArray>()
        entries["META-INF/MANIFEST.MF"] = buildManifest(spec)
        if (spec.includeLoaderClass) {
            entries["org/springframework/boot/loader/launch/JarLauncher.class"] =
                buildClass("org/springframework/boot/loader/launch/JarLauncher", 65)
        }
        for ((rel, bytes) in spec.appClasses) {
            entries["BOOT-INF/classes/$rel"] = bytes
        }
        for ((jarName, contents) in spec.libJars) {
            entries["BOOT-INF/lib/$jarName"] = buildPlainJarBytes(contents)
        }
        entries.putAll(spec.extraEntries)
        writeJar(outputJar, entries)
        return outputJar
    }

    fun buildExplodedPreNative(
        classesDir: Path,
        libsDir: Path,
        configure: Spec.() -> Unit,
    ): Pair<Path, List<Path>> {
        val spec = Spec().apply { includeLoaderClass = false }.apply(configure)
        ensureDefaultSpringRoots(spec)
        Files.createDirectories(classesDir)
        Files.createDirectories(libsDir)
        for ((rel, bytes) in spec.appClasses) {
            val target = classesDir.resolve(rel)
            Files.createDirectories(target.parent)
            Files.write(target, bytes)
        }
        for ((entryPath, bytes) in spec.extraEntries) {
            val clean = entryPath.removePrefix("BOOT-INF/classes/")
            val target = classesDir.resolve(clean)
            Files.createDirectories(target.parent)
            Files.write(target, bytes)
        }
        val jarPaths = mutableListOf<Path>()
        for ((jarName, contents) in spec.libJars) {
            val jarPath = libsDir.resolve(jarName)
            Files.write(jarPath, buildPlainJarBytes(contents))
            jarPaths.add(jarPath)
        }
        return classesDir to jarPaths
    }

    fun buildClass(
        internalName: String,
        majorVersion: Int = 69,
        superClass: String = "java/lang/Object",
        visibleClassAnnotations: List<Annotation> = emptyList(),
        block: (ClassBuilder) -> Unit = {},
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(majorVersion, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ClassDesc.ofInternalName(superClass))
            if (visibleClassAnnotations.isNotEmpty()) {
                cb.with(RuntimeVisibleAnnotationsAttribute.of(visibleClassAnnotations))
            }
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ClassDesc.ofInternalName(superClass), "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
            block(cb)
        }

    fun addVoidMethod(
        cb: ClassBuilder,
        name: String,
        descriptor: String = "()V",
        flags: Int = ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
        visibleAnnotations: List<Annotation> = emptyList(),
        invisibleAnnotations: List<Annotation> = emptyList(),
        body: (CodeBuilder) -> Unit,
    ) {
        cb.withMethod(name, MethodTypeDesc.ofDescriptor(descriptor), flags) { mb ->
            if (visibleAnnotations.isNotEmpty()) {
                mb.with(RuntimeVisibleAnnotationsAttribute.of(visibleAnnotations))
            }
            if (invisibleAnnotations.isNotEmpty()) {
                mb.with(RuntimeInvisibleAnnotationsAttribute.of(invisibleAnnotations))
            }
            mb.withCode(body)
        }
    }

    fun addNativeMethod(
        cb: ClassBuilder,
        name: String,
        descriptor: String = "()V",
    ) {
        cb.withMethod(name, MethodTypeDesc.ofDescriptor(descriptor), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC or ClassFile.ACC_NATIVE) { _ -> }
    }

    fun ldcString(
        code: CodeBuilder,
        value: String,
    ) {
        code.ldc(code.constantPool().stringEntry(value))
    }

    fun annotation(
        internalClass: String,
        vararg elements: AnnotationElement,
    ): Annotation = Annotation.of(ClassDesc.ofInternalName(internalClass), elements.toList())

    fun stringArrayElement(
        name: String,
        vararg values: String,
    ): AnnotationElement = AnnotationElement.of(name, AnnotationValue.ofArray(values.map { AnnotationValue.ofString(it) }))

    fun classArrayElement(
        name: String,
        vararg internalClasses: String,
    ): AnnotationElement =
        AnnotationElement.of(
            name,
            AnnotationValue.ofArray(internalClasses.map { AnnotationValue.ofClass(ClassDesc.ofInternalName(it)) }),
        )

    fun emitLambdaInvoke(
        code: CodeBuilder,
        hostInternal: String,
        lambdaMethod: String,
        lambdaDescriptor: String = "()V",
    ) {
        val bsm =
            MethodHandleDesc.ofMethod(
                java.lang.constant.DirectMethodHandleDesc.Kind.STATIC,
                ClassDesc.ofInternalName("java/lang/invoke/LambdaMetafactory"),
                "metafactory",
                MethodTypeDesc.ofDescriptor(
                    "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;" +
                        "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)" +
                        "Ljava/lang/invoke/CallSite;",
                ),
            )
        val targetHandle =
            MethodHandleDesc.ofMethod(
                java.lang.constant.DirectMethodHandleDesc.Kind.STATIC,
                ClassDesc.ofInternalName(hostInternal),
                lambdaMethod,
                MethodTypeDesc.ofDescriptor(lambdaDescriptor),
            )
        code.invokedynamic(
            DynamicCallSiteDesc.of(
                bsm,
                "run",
                MethodTypeDesc.ofDescriptor("()Ljava/lang/Runnable;"),
                MethodTypeDesc.ofDescriptor(lambdaDescriptor),
                targetHandle,
                MethodTypeDesc.ofDescriptor(lambdaDescriptor),
            ),
        )
        code.pop()
    }

    private fun ensureDefaultSpringRoots(spec: Spec) {
        val start = spec.startClass ?: return
        if ("$start.class" !in spec.appClasses) {
            spec.appClass(start) { cb ->
                addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                    code.return_()
                }
            }
        }
        val aotInit = "${start}__ApplicationContextInitializer"
        if (spec.includeAotInitializer && "$aotInit.class" !in spec.appClasses) {
            spec.appClass(aotInit)
        }
    }

    private fun buildManifest(spec: Spec): ByteArray {
        val lines = buildList {
            add("Manifest-Version: 1.0")
            add("Main-Class: ${spec.mainClass}")
            add("Spring-Boot-Version: ${spec.springBootVersion}")
            spec.startClass?.let { add("Start-Class: ${it.replace('/', '.')}") }
        }
        return lines.joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
    }

    private fun buildPlainJarBytes(entries: Map<String, ByteArray>): ByteArray {
        val baos = ByteArrayOutputStream()
        JarOutputStream(baos).use { jos ->
            for ((path, bytes) in entries.toSortedMap()) {
                jos.putNextEntry(JarEntry(path))
                jos.write(bytes)
                jos.closeEntry()
            }
        }
        return baos.toByteArray()
    }

    private fun writeJar(
        output: Path,
        entries: Map<String, ByteArray>,
    ) {
        output.parent?.let { Files.createDirectories(it) }
        JarOutputStream(Files.newOutputStream(output)).use { jos ->
            for ((path, bytes) in entries.toSortedMap()) {
                val entry = ZipEntry(path).apply {
                    if (path.endsWith(".jar")) {
                        method = ZipEntry.STORED
                        size = bytes.size.toLong()
                        compressedSize = bytes.size.toLong()
                        crc = CRC32().apply { update(bytes) }.value
                    }
                }
                jos.putNextEntry(entry)
                jos.write(bytes)
                jos.closeEntry()
            }
        }
    }
}
