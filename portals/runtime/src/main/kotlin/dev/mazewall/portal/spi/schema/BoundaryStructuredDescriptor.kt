@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [schema-boundary] Shared structured DTO validator inspects java.lang.reflect record, constructor, and field metadata.

package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.BoundaryTypes.NullableInspector
import dev.mazewall.portal.spi.schema.BoundaryTypes.PathContext
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.lang.reflect.Type

internal object BoundaryStructuredDescriptor {
    fun validateStructuredType(
        type: Class<*>,
        context: PathContext,
    ) {
        require(!type.isArray) {
            "portal boundary ${context.path}: forbids array type ${type.name}; only byte[], int[], long[], float[], and double[] are allowed"
        }
        require(type != java.io.InputStream::class.java && !java.io.InputStream::class.java.isAssignableFrom(type)) {
            "portal boundary ${context.path}: forbids type ${type.name}; " +
                "annotate with @PortalInputSnapshotAdapter or use PortalBlob"
        }
        require(type != java.nio.file.Path::class.java && !java.nio.file.Path::class.java.isAssignableFrom(type)) {
            "portal boundary ${context.path}: forbids type ${type.name}; " +
                "use Capability.ReadFd + PortalGrantRoots instead of raw filesystem paths"
        }
        require(type != java.io.File::class.java && !java.io.File::class.java.isAssignableFrom(type)) {
            "portal boundary ${context.path}: forbids type ${type.name}; " +
                "use Capability.ReadFd + PortalGrantRoots instead of raw filesystem paths"
        }
        require(!type.name.startsWith("java.time.")) {
            "portal boundary ${context.path}: forbids type ${type.name}; " +
                "unsupported java.time type — register a PortalTypeAdapter"
        }
        require(!type.isInterface && !type.isPrimitive) { "portal boundary ${context.path}: forbids type ${type.name}" }
        require(!Modifier.isAbstract(type.modifiers)) { "portal boundary ${context.path}: abstract DTO ${type.name} is not constructible" }
        require(!isJdkForbidden(type)) {
            "portal boundary ${context.path}: forbids type ${type.name}; " +
                "allowed: primitives, String, primitive arrays, standard value types, records/POJOs/sealed types of those, Capability.ReadFd"
        }
        validateVisibility(type, context)
    }

    fun validateVisibility(
        type: Class<*>,
        context: PathContext,
    ) {
        require(Modifier.isPublic(type.modifiers)) { "portal boundary ${context.path}: type ${type.name} must be public" }
        require(!type.isLocalClass && !type.isAnonymousClass) {
            "portal boundary ${context.path}: type ${type.name} must be a top-level or static nested class"
        }
        require(!type.isMemberClass || Modifier.isStatic(type.modifiers)) {
            "portal boundary ${context.path}: member type ${type.name} must be static"
        }
        var enclosing = type.enclosingClass
        while (enclosing != null) {
            require(Modifier.isPublic(enclosing.modifiers)) {
                "portal boundary ${context.path}: type ${type.name} enclosing class ${enclosing.name} must be public"
            }
            enclosing = enclosing.enclosingClass
        }
    }

    internal fun isJdkForbiddenName(name: String): Boolean =
        name.startsWith("java.io.") ||
            name.startsWith("java.nio.") ||
            name.startsWith("java.net.") ||
            name.startsWith("java.util.") ||
            name.startsWith("javax.") ||
            name.startsWith("kotlin.jvm.functions.") ||
            name == "java.lang.Object" ||
            name == "java.lang.Class"

    private fun isJdkForbidden(type: Class<*>): Boolean = isJdkForbiddenName(type.name)

    fun describeRecord(
        type: Class<*>,
        context: PathContext,
        stack: MutableSet<String>,
        nullableInspector: NullableInspector,
        adapters: Map<Class<*>, BoundaryTypes.AdapterSpec> = emptyMap(),
    ): Kind.Value {
        val constructor = BoundaryTypes.findRecordCanonicalConstructor(type)
        require(constructor != null && Modifier.isPublic(constructor.modifiers)) {
            "portal boundary ${context.path}: record ${type.name} must have a public canonical constructor"
        }
        val components =
            type.recordComponents.mapIndexed { index, component ->
                val name = component.name
                require(name.isNotBlank()) { "record ${type.name} has an unnamed component" }
                require(Modifier.isPublic(component.accessor.modifiers)) {
                    "portal boundary ${context.path}: record ${type.name} component $name has no public readable accessor"
                }
                val fieldContext = context.field(name)
                require(!nullableInspector.hasUnsupportedNullableTypeArgument(type, index, component, null)) {
                    "portal boundary ${fieldContext.path}: nullable generic type arguments in DTO components are not supported"
                }
                val isNullable = nullableInspector.isRecordComponentNullable(type, index, component)
                if (isNullable) {
                    require(!component.type.isPrimitive) {
                        "portal boundary ${fieldContext.path}: primitive component cannot be nullable"
                    }
                }
                val reader =
                    if (type.getAnnotation(Metadata::class.java) != null) {
                        Kind.Reader.KotlinProperty(name)
                    } else {
                        Kind.Reader.Method(component.accessor.name)
                    }
                val baseKind = BoundaryTypes.kindOfValue(component.genericType, fieldContext, stack, nullableInspector, adapters)
                val componentKind = if (isNullable) Kind.NullableT(baseKind) else baseKind
                Kind.Component(name, componentKind, reader, component.genericType)
            }
        require(components.isNotEmpty()) { "record ${type.name} has no components" }
        return Kind.RecordT(BoundaryTypeName.fromClass(type), java.util.List.copyOf(components))
    }

    fun describePojo(
        type: Class<*>,
        context: PathContext,
        stack: MutableSet<String>,
        nullableInspector: NullableInspector,
        adapters: Map<Class<*>, BoundaryTypes.AdapterSpec> = emptyMap(),
    ): Kind.Value {
        val constructors = type.constructors.filter { Modifier.isPublic(it.modifiers) && it.parameterCount > 0 }
        val constructor =
            constructors.singleOrNull()
                ?: throw IllegalArgumentException(
                    "portal boundary ${context.path}: forbids type ${type.name}: need a java record or a single public all-args constructor",
                )
        val genericParamTypes = constructor.genericParameterTypes
        val components =
            constructor.parameters.mapIndexed { index, parameter ->
                val name = parameter.name
                require(!name.matches(Regex("arg\\d+"))) {
                    "portal POJO ${type.name} lost constructor parameter names; compile with -parameters or use a record"
                }
                val genericType = genericParamTypes[index]
                val fieldContext = context.field(name)
                require(!nullableInspector.hasUnsupportedNullableTypeArgument(type, index, null, parameter)) {
                    "portal boundary ${fieldContext.path}: nullable generic type arguments in DTO components are not supported"
                }
                val isNullable = nullableInspector.isPojoComponentNullable(type, index, parameter, name)
                if (isNullable) {
                    require(!parameter.type.isPrimitive) {
                        "portal boundary ${fieldContext.path}: primitive component cannot be nullable"
                    }
                }
                if (type.getAnnotation(Metadata::class.java) != null) {
                    require(
                        type.declaredFields.any {
                            it.name == name && !Modifier.isStatic(it.modifiers) && BoundaryTypes.sameGenericBoundaryType(it.genericType, genericType)
                        },
                    ) {
                        "portal boundary ${fieldContext.path}: portal Kotlin component ${type.name}.$name " +
                            "must be a constructor-backed property; computed and delegated readers cannot reconstruct evidence"
                    }
                }
                val reader = readableAccessor(type, name, genericType)
                val baseKind = BoundaryTypes.kindOfValue(genericType, fieldContext, stack, nullableInspector, adapters)
                val componentKind = if (isNullable) Kind.NullableT(baseKind) else baseKind
                Kind.Component(name, componentKind, reader, genericType)
            }
        return Kind.RecordT(BoundaryTypeName.fromClass(type), java.util.List.copyOf(components))
    }

    private fun isBooleanType(type: Type): Boolean =
        type == Boolean::class.javaPrimitiveType ||
            type == Boolean::class.javaObjectType

    private fun candidateMethodNames(
        component: String,
        expectedType: Type,
    ): List<String> {
        val suffix = BoundaryTypes.capitalizeAscii(component)
        return if (isBooleanType(expectedType)) {
            listOf(component, "get$suffix", "is$suffix")
        } else {
            listOf(component, "get$suffix")
        }
    }

    private fun readableAccessor(
        type: Class<*>,
        component: String,
        expectedType: Type,
    ): Kind.Reader {
        findKotlinPropertyAccessor(type, component, expectedType)?.let { return it }
        val candidateNames = candidateMethodNames(component, expectedType)
        val methods =
            type.methods.filter {
                it.name in candidateNames && it.parameterCount == 0 && Modifier.isPublic(it.modifiers) && !Modifier.isStatic(it.modifiers)
            }
        val compatible =
            candidateNames.firstNotNullOfOrNull { name ->
                methods.firstOrNull { it.name == name && BoundaryTypes.sameGenericBoundaryType(it.genericReturnType, expectedType) }
            }
        if (compatible != null) {
            return if (isKotlinPropertyAccessor(type, component, expectedType, compatible)) {
                Kind.Reader.KotlinProperty(component)
            } else {
                Kind.Reader.Method(compatible.name)
            }
        }

        val fields = type.fields.filter { it.name == component && Modifier.isPublic(it.modifiers) && !Modifier.isStatic(it.modifiers) }
        val field = fields.firstOrNull { BoundaryTypes.sameGenericBoundaryType(it.genericType, expectedType) }
        if (field != null) return Kind.Reader.Field(field.name)

        val suffix = BoundaryTypes.capitalizeAscii(component)
        require(methods.isEmpty() && fields.isEmpty()) {
            "portal POJO ${type.name} component $component needs a type-compatible reader for ${expectedType.typeName}"
        }
        throw IllegalArgumentException(
            "portal POJO ${type.name} component $component needs a public readable accessor ($component(), get$suffix(), or public field)",
        )
    }

    private fun findKotlinPropertyAccessor(
        type: Class<*>,
        component: String,
        expectedType: Type,
    ): Kind.Reader? {
        if (type.getAnnotation(Metadata::class.java) == null) return null
        val expectedGetter = BoundaryTypes.kotlinGetterName(component)
        val kotlinGetter =
            type.methods.firstOrNull {
                it.name == expectedGetter &&
                    it.parameterCount == 0 &&
                    Modifier.isPublic(it.modifiers) &&
                    !Modifier.isStatic(it.modifiers) &&
                    BoundaryTypes.sameGenericBoundaryType(it.genericReturnType, expectedType)
            }
        return if (kotlinGetter != null && isKotlinPropertyAccessor(type, component, expectedType, kotlinGetter)) {
            Kind.Reader.KotlinProperty(component)
        } else {
            null
        }
    }

    private fun isKotlinPropertyAccessor(
        type: Class<*>,
        component: String,
        expectedType: Type,
        accessor: Method,
    ): Boolean {
        if (type.getAnnotation(Metadata::class.java) == null) return false
        val hasCompatibleBackingField =
            type.declaredFields.any {
                it.name == component && !Modifier.isStatic(it.modifiers) && BoundaryTypes.sameGenericBoundaryType(it.genericType, expectedType)
            }
        if (!hasCompatibleBackingField) return false
        return accessor.name == BoundaryTypes.kotlinGetterName(component)
    }
}
