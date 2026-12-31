package dev.mazewall.portal.codegen

import com.squareup.kotlinpoet.AnnotationSpec
import com.squareup.kotlinpoet.ClassName
import com.squareup.kotlinpoet.CodeBlock
import com.squareup.kotlinpoet.FunSpec
import com.squareup.kotlinpoet.KModifier
import com.squareup.kotlinpoet.NameAllocator
import com.squareup.kotlinpoet.ParameterizedTypeName.Companion.parameterizedBy
import com.squareup.kotlinpoet.PropertySpec
import com.squareup.kotlinpoet.TypeName
import com.squareup.kotlinpoet.TypeSpec
import com.squareup.kotlinpoet.UNIT
import com.squareup.kotlinpoet.asClassName
import dev.mazewall.portal.codegen.PortalCodecEmitter.containsRecord
import dev.mazewall.portal.codegen.PortalCodecEmitter.decode
import dev.mazewall.portal.codegen.PortalCodecEmitter.decodeDeferred
import dev.mazewall.portal.codegen.PortalCodecEmitter.writeEncoded
import dev.mazewall.portal.codegen.PortalStubGenerator.MethodKotlinTypes
import dev.mazewall.portal.codegen.PortalStubGenerator.resolveMethodKotlinTypes
import dev.mazewall.portal.codegen.PortalStubGenerator.typeName
import dev.mazewall.portal.spi.PortalGeneratedNames
import dev.mazewall.portal.spi.schema.BoundaryTypes
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind

@OptIn(com.squareup.kotlinpoet.DelicateKotlinPoetApi::class)
internal object PortalOperationGenerator {
    private val generatedPortalMethod = ClassName("dev.mazewall.portal.wire", "PortalMethod").nestedClass("Generated")
    private val replyBudgetProfile = ClassName("dev.mazewall.portal.wire", "ReplyBudgetProfile")
    private val codecReader = ClassName("dev.mazewall.portal.wire", "PortalCodec").nestedClass("Reader")
    private val grantRootId = ClassName("dev.mazewall.portal", "PortalGrantRootId")
    private val readFd = ClassName("dev.mazewall.portal", "Capability").nestedClass("ReadFd")
    private val invalidRootNameCharacter = Regex("[^A-Z0-9_]")
    private val internalOptIn = AnnotationSpec
        .builder(ClassName("kotlin", "OptIn"))
        .addMember("%T::class", ClassName("dev.mazewall.platform.lifecycle", "MazewallInternal"))
        .build()

    fun supportsOperation(method: PortalMethodSchema): Boolean =
        method.request.parameters.none {
            it.kind is Kind.InputSnapshot || it.kind is Kind.Blob || it.kind is Kind.CallbackT
        } &&
            method.reply.kind !is Kind.Blob &&
            method.reply.kind !is Kind.HandleT

    fun addGrantRoots(
        schema: PortalServiceSchema,
        companion: TypeSpec.Builder,
    ) {
        val roots = (schema.methods + schema.handles.flatMap { it.methods })
            .flatMap { it.request.parameters.mapNotNull(PortalParameterSchema::grantRoot) }
            .distinct()
            .sorted()
        require(roots.distinctBy(::rootName).size == roots.size) { "Portal grant roots have colliding generated names in ${schema.service.name}: $roots" }
        roots.forEach { root ->
            companion.addProperty(
                PropertySpec
                    .builder("GRANT_ROOT_${rootName(root)}", grantRootId)
                    .getter(
                        FunSpec
                            .getterBuilder()
                            .addAnnotation(
                                AnnotationSpec
                                    .builder(ClassName("kotlin", "OptIn"))
                                    .addMember("%T::class", ClassName("kotlin", "ExperimentalStdlibApi"))
                                    .build(),
                            ).addAnnotation(ClassName("kotlin.jvm", "JvmExposeBoxed"))
                            .addStatement("return %T(%S)", grantRootId, root)
                            .build(),
                    ).build(),
            )
        }
    }

    private fun rootName(root: String): String = root.uppercase(java.util.Locale.ROOT).replace(invalidRootNameCharacter, "_")

    fun property(
        service: Class<*>,
        method: PortalMethodSchema,
        name: String,
        schemaId: String,
        stub: TypeSpec.Builder,
    ): PropertySpec {
        val types = resolveMethodKotlinTypes(service, method.method)
        val parameterTypes = method.request.parameters.mapIndexed { index, parameter ->
            parameter.grantRoot?.let { readFd }
                ?: typeName(parameter.type, types.parameters.getOrNull(index), types.bindings).copy(nullable = parameter.nullable)
        }
        val argumentType = when (parameterTypes.size) {
            0 -> UNIT
            1 -> parameterTypes.single()
            else -> {
                val argumentName = "Arguments${method.id}"
                val arguments = TypeSpec.classBuilder(argumentName).addModifiers(KModifier.DATA)
                val constructor = FunSpec.constructorBuilder()
                parameterTypes.forEachIndexed { index, parameter ->
                    val field = "value$index"
                    constructor.addParameter(field, parameter)
                    arguments.addProperty(PropertySpec.builder(field, parameter).initializer(field).build())
                }
                stub.addType(arguments.primaryConstructor(constructor.build()).build())
                ClassName(service.packageName, PortalGeneratedNames.stubBinaryName(service).substringAfterLast('.'), argumentName)
            }
        }
        val returnType = typeName(method.reply.type, types.returnType, types.bindings).copy(nullable = method.reply.nullable)
        val descriptor = ClassName("dev.mazewall.portal", "PortalOperation").parameterizedBy(service.asClassName(), argumentType, returnType)
        val signature = method.method.name + "#" + method.method.parameterTypes.joinToString(",") { it.name }
        val initializer = CodeBlock
            .builder()
            .add("%T(%T::class.java, %S, %S, %T(%L),\n", descriptor, service.asClassName(), signature, schemaId, generatedPortalMethod, method.id)
            .indent()
        addOperationEncoder(initializer, method)
        addOperationDecoder(initializer, method.reply, types, returnType, "${service.name}.${method.method.name}.return")
        val grantIndexes = method.request.parameters.indices
            .filter { method.request.parameters[it].kind is Kind.ReadFd }
        if (grantIndexes.isNotEmpty()) {
            initializer.add("grants = { argument -> listOf(")
            grantIndexes.forEachIndexed { index, parameter ->
                if (index > 0) initializer.add(", ")
                initializer.add("%L", argumentExpression(method, parameter))
            }
            initializer.add(") },\n")
        } else {
            initializer.add("grants = null,\n")
        }
        val profile = BoundaryTypes.replyBudgetProfileFor(method.reply.kind)
        initializer.add("replyProfile = %T.%L,\n", replyBudgetProfile, profile.name)
        initializer.unindent().add(")")
        return PropertySpec
            .builder(name, descriptor)
            .addAnnotation(JvmField::class)
            .addAnnotation(internalOptIn)
            .initializer(initializer.build())
            .build()
    }

    private fun addOperationEncoder(
        code: CodeBlock.Builder,
        method: PortalMethodSchema,
    ) {
        if (method.request.parameters.all { it.kind is Kind.ReadFd }) {
            code.add("{ _, _ -> },\n")
            return
        }
        val names = NameAllocator().apply {
            newName("writer", "writer")
            newName("argument", Any())
        }
        code.add("{ writer, argument ->\n").indent()
        method.request.parameters.forEachIndexed { index, parameter ->
            when (parameter.kind) {
                Kind.ReadFd -> Unit
                is Kind.CallbackT -> error("PortalOperation does not support @PortalCallback")
                Kind.Blob, is Kind.InputSnapshot -> error("PortalOperation does not support auxiliary descriptors: ${parameter.kind}")
                is Kind.Value ->
                    code.add(writeEncoded(parameter.kind, CodeBlock.of("writer"), argumentExpression(method, index), parameter.nullable, names, method.request.parameters.size == 1))
            }
        }
        code.unindent().add("},\n")
    }

    private fun argumentExpression(
        method: PortalMethodSchema,
        index: Int,
    ): CodeBlock = if (method.request.parameters.size == 1) CodeBlock.of("argument") else CodeBlock.of("argument.value%L", index)

    private fun addOperationDecoder(
        code: CodeBlock.Builder,
        reply: PortalReplySchema,
        types: MethodKotlinTypes,
        returnType: TypeName,
        context: String,
    ) {
        code.add("{ payload ->\n").indent()
        code.addStatement("val reader = %T(payload, %S)", codecReader, context)
        val reader = CodeBlock.of("reader")
        val names = NameAllocator().apply { newName("reader", "reader") }
        when (val kind = reply.kind) {
            Kind.UnitT -> code.addStatement("val build: () -> %T = { }", UNIT)
            Kind.Blob -> error("PortalOperation does not support outbound PortalBlob")
            is Kind.HandleT -> error("PortalOperation does not support @PortalHandle")
            is Kind.Value ->
                if (containsRecord(kind)) {
                    code.addStatement(
                        "val build: () -> %T = %L",
                        returnType,
                        decodeDeferred(kind, reader, reply.nullable, types.returnType, types.bindings, names),
                    )
                } else {
                    code.addStatement("val value = %L", decode(kind, reader, reply.nullable, types.returnType, types.bindings))
                    code.addStatement("val build: () -> %T = { value }", returnType)
                }
        }
        code.addStatement("reader.requireExhausted()")
        code.addStatement("build")
        code.unindent().add("},\n")
    }
}
