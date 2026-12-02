package io.mazewall.portal.codegen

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
import io.mazewall.portal.PortalGeneratedNames
import io.mazewall.portal.codegen.PortalStubGenerator.MethodKotlinTypes
import io.mazewall.portal.codegen.PortalStubGenerator.containsRecord
import io.mazewall.portal.codegen.PortalStubGenerator.decode
import io.mazewall.portal.codegen.PortalStubGenerator.decodeDeferred
import io.mazewall.portal.codegen.PortalStubGenerator.resolveMethodKotlinTypes
import io.mazewall.portal.codegen.PortalStubGenerator.typeName
import io.mazewall.portal.codegen.PortalStubGenerator.writeEncoded

@OptIn(com.squareup.kotlinpoet.DelicateKotlinPoetApi::class)
internal object PortalOperationGenerator {
    private val generatedPortalMethod = ClassName("io.mazewall.portal", "PortalMethod").nestedClass("Generated")
    private val codecReader = ClassName("io.mazewall.portal", "PortalCodec").nestedClass("Reader")
    private val declaredExceptionMapper = ClassName("io.mazewall.portal", "PortalDeclaredExceptionMapper")
    private val readRoot = ClassName("io.mazewall.portal", "PortalReadRoot")
    private val readGrant = ClassName("io.mazewall.portal", "PortalReadGrant")
    private val invalidRootNameCharacter = Regex("[^A-Z0-9_]")
    private val internalOptIn = AnnotationSpec
        .builder(ClassName("kotlin", "OptIn"))
        .addMember("%T::class", ClassName("io.mazewall.platform.lifecycle", "MazewallInternal"))
        .build()

    fun addGrantRoots(
        schema: PortalServiceSchema,
        stub: TypeSpec.Builder,
        companion: TypeSpec.Builder,
    ) {
        val roots = schema.methods
            .flatMap { it.parameters.mapNotNull(PortalParameterSchema::grantRoot) }
            .distinct()
            .sorted()
        require(roots.distinctBy(::rootName).size == roots.size) { "Portal grant roots have colliding generated names in ${schema.service.name}: $roots" }
        roots.forEach { root ->
            val marker = rootMarker(schema.service, root)
            stub.addType(TypeSpec.classBuilder(marker.simpleName).primaryConstructor(FunSpec.constructorBuilder().addModifiers(KModifier.PRIVATE).build()).build())
            companion.addProperty(
                PropertySpec
                    .builder("GRANT_ROOT_${rootName(root)}", readRoot.parameterizedBy(marker))
                    .addAnnotation(JvmField::class)
                    .addAnnotation(internalOptIn)
                    .initializer("%T(%S)", readRoot, root)
                    .build(),
            )
        }
    }

    private fun rootName(root: String): String = root.uppercase().replace(invalidRootNameCharacter, "_")

    private fun rootMarker(
        service: Class<*>,
        root: String,
    ): ClassName = ClassName(service.packageName, PortalGeneratedNames.stubBinaryName(service).substringAfterLast('.'), "GrantRoot_${rootName(root)}")

    fun property(
        service: Class<*>,
        method: PortalMethodSchema,
        name: String,
        schemaId: String,
        stub: TypeSpec.Builder,
    ): PropertySpec {
        val types = resolveMethodKotlinTypes(service, method.method)
        val parameterTypes = method.parameters.mapIndexed { index, parameter ->
            parameter.grantRoot?.let { readGrant.parameterizedBy(rootMarker(service, it)) }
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
        val returnType = typeName(method.returnType, types.returnType, types.bindings).copy(nullable = method.returnNullable)
        val descriptor = ClassName("io.mazewall.portal", "PortalOperation").parameterizedBy(service.asClassName(), argumentType, returnType)
        val signature = method.method.name + "#" + method.method.parameterTypes.joinToString(",") { it.name }
        val initializer = CodeBlock
            .builder()
            .add("%T(%T::class.java, %S, %S, %T(%L),\n", descriptor, service.asClassName(), signature, schemaId, generatedPortalMethod, method.id)
            .indent()
        addOperationEncoder(initializer, method)
        addOperationDecoder(initializer, method, types, returnType, "${service.name}.${method.method.name}.return")
        val declared = method.method.exceptionTypes
        if (declared.isNotEmpty()) {
            initializer.add("{ remote -> %T.rethrow(remote, arrayOf(", declaredExceptionMapper)
            declared.forEachIndexed { index, type ->
                if (index > 0) initializer.add(", ")
                initializer.add("%T::class.java", type.asClassName())
            }
            initializer.add(")) },\n")
        }
        val grantIndexes = method.parameters.indices.filter { method.parameters[it].kind is BoundaryTypes.Kind.ReadFd }
        if (grantIndexes.isNotEmpty()) {
            initializer.add("grants = { argument -> listOf(")
            grantIndexes.forEachIndexed { index, parameter ->
                if (index > 0) initializer.add(", ")
                initializer.add("%L", argumentExpression(method, parameter))
                if (method.parameters[parameter].grantRoot != null) initializer.add(".asReadFd()")
            }
            initializer.add(") },\n")
        }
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
        if (method.parameters.all { it.kind is BoundaryTypes.Kind.ReadFd }) {
            code.add("{ _, _ -> },\n")
            return
        }
        val names = NameAllocator().apply {
            newName("writer", "writer")
            newName("argument", Any())
        }
        code.add("{ writer, argument ->\n").indent()
        method.parameters.forEachIndexed { index, parameter ->
            if (parameter.kind !is BoundaryTypes.Kind.ReadFd) {
                code.add(writeEncoded(parameter.kind, CodeBlock.of("writer"), argumentExpression(method, index), parameter.nullable, names, method.parameters.size == 1))
            }
        }
        code.unindent().add("},\n")
    }

    private fun argumentExpression(
        method: PortalMethodSchema,
        index: Int,
    ): CodeBlock = if (method.parameters.size == 1) CodeBlock.of("argument") else CodeBlock.of("argument.value%L", index)

    private fun addOperationDecoder(
        code: CodeBlock.Builder,
        method: PortalMethodSchema,
        types: MethodKotlinTypes,
        returnType: TypeName,
        context: String,
    ) {
        code.add("{ payload ->\n").indent()
        code.addStatement("val reader = %T(payload, %S)", codecReader, context)
        val reader = CodeBlock.of("reader")
        val names = NameAllocator().apply { newName("reader", "reader") }
        when {
            method.returnKind is BoundaryTypes.Kind.UnitT -> code.addStatement("val build: () -> %T = { }", UNIT)
            containsRecord(method.returnKind) -> code.addStatement(
                "val build: () -> %T = %L",
                returnType,
                decodeDeferred(method.returnKind, reader, method.returnNullable, types.returnType, types.bindings, names),
            )
            else -> {
                code.addStatement("val value = %L", decode(method.returnKind, reader, method.returnNullable, types.returnType, types.bindings))
                code.addStatement("val build: () -> %T = { value }", returnType)
            }
        }
        code.addStatement("reader.requireExhausted()")
        code.addStatement("build")
        code.unindent().add("},\n")
    }
}
