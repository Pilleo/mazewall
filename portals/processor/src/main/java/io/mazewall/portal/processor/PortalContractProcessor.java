// @ref: docs/architecture/portals.md
package io.mazewall.portal.processor;

import io.mazewall.portal.spi.schema.BoundaryTypes;
import java.io.InputStream;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.annotation.processing.AbstractProcessor;
import javax.annotation.processing.RoundEnvironment;
import javax.annotation.processing.SupportedAnnotationTypes;
import javax.annotation.processing.SupportedSourceVersion;
import javax.lang.model.SourceVersion;
import javax.lang.model.element.AnnotationMirror;
import javax.lang.model.element.AnnotationValue;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.NestingKind;
import javax.lang.model.element.RecordComponentElement;
import javax.lang.model.element.TypeElement;
import javax.lang.model.element.VariableElement;
import javax.lang.model.type.ArrayType;
import javax.lang.model.type.DeclaredType;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.TypeMirror;
import javax.tools.Diagnostic;

/**
 * Build-agnostic JSR-269 annotation processor validating {@link PortalContract} interfaces at
 * {@code javac} time against the shared {@link BoundaryTypes} contract rules.
 */
@SupportedAnnotationTypes("io.mazewall.portal.processor.PortalContract")
@SupportedSourceVersion(SourceVersion.RELEASE_25)
public final class PortalContractProcessor extends AbstractProcessor {
    private static final int MAX_SCHEMA_DEPTH = 32;
    private static final String INPUT_SNAPSHOT_ADAPTER =
            "io.mazewall.portal.PortalInputSnapshotAdapter";
    private static final Set<String> SINGLE_ARG_CONTAINERS =
            Set.of("java.util.List", "java.util.Set", "java.util.Optional");
    private static final Set<String> NULLABLE_ANNOTATIONS =
            Set.of(
                    "org.jetbrains.annotations.Nullable",
                    "org.jspecify.annotations.Nullable",
                    "javax.annotation.Nullable",
                    "jakarta.annotation.Nullable");
    private static final Set<String> OBJECT_METHOD_NAMES =
            Set.of("equals", "hashCode", "toString");

    public PortalContractProcessor() {}

    @Override
    public boolean process(Set<? extends TypeElement> annotations, RoundEnvironment roundEnv) {
        if (annotations.isEmpty()) {
            return false;
        }
        for (Element element : roundEnv.getElementsAnnotatedWith(PortalContract.class)) {
            if (element instanceof TypeElement contract) {
                validateContract(contract);
            } else {
                error(element, "@PortalContract may only be applied to a public interface");
            }
        }
        return false;
    }

    private void validateContract(TypeElement contract) {
        if (contract.getKind() != ElementKind.INTERFACE
                || !contract.getModifiers().contains(Modifier.PUBLIC)) {
            error(
                    contract,
                    "portal contract " + contract.getQualifiedName() + " must be a public interface");
            return;
        }
        if (!contract.getTypeParameters().isEmpty()) {
            error(
                    contract,
                    "portal contract " + contract.getQualifiedName() + " must not declare type parameters");
            return;
        }
        String serviceName = contract.getQualifiedName().toString();
        for (Element enclosed : contract.getEnclosedElements()) {
            if (enclosed instanceof ExecutableElement method && isContractMethod(method)) {
                validateMethod(serviceName, method);
            }
        }
    }

    private boolean isContractMethod(ExecutableElement method) {
        Set<Modifier> modifiers = method.getModifiers();
        if (method.getKind() != ElementKind.METHOD
                || modifiers.contains(Modifier.STATIC)
                || modifiers.contains(Modifier.DEFAULT)
                || modifiers.contains(Modifier.PRIVATE)) {
            return false;
        }
        return !OBJECT_METHOD_NAMES.contains(method.getSimpleName().toString());
    }

    private void validateMethod(String serviceName, ExecutableElement method) {
        String methodName = method.getSimpleName().toString();
        if (!method.getTypeParameters().isEmpty()) {
            error(
                    method,
                    "portal boundary "
                            + serviceName
                            + "."
                            + methodName
                            + ": generic methods are forbidden");
            return;
        }
        for (VariableElement param : method.getParameters()) {
            BoundaryTypes.PathContext ctx =
                    BoundaryTypes.PathContext.Companion.parameter(
                            serviceName, methodName, param.getSimpleName().toString());
            AnnotationMirror snapshot = findAnnotation(param, INPUT_SNAPSHOT_ADAPTER);
            if (snapshot != null) {
                validateInputSnapshotParameter(param, snapshot, ctx);
            } else {
                validateType(param.asType(), Role.PARAMETER, ctx, new HashSet<>(), 0, param);
            }
        }
        BoundaryTypes.PathContext returnCtx =
                BoundaryTypes.PathContext.Companion.returnType(serviceName, methodName);
        validateType(method.getReturnType(), Role.RESULT, returnCtx, new HashSet<>(), 0, method);
    }

    private void validateInputSnapshotParameter(
            VariableElement param, AnnotationMirror snapshot, BoundaryTypes.PathContext ctx) {
        TypeMirror type = param.asType();
        if (!(type instanceof DeclaredType declared)
                || !(declared.asElement() instanceof TypeElement te)
                || !te.getQualifiedName().contentEquals("java.io.InputStream")) {
            error(
                    param,
                    "portal boundary "
                            + ctx.getPath()
                            + ": @PortalInputSnapshotAdapter is supported only on an InputStream parameter");
            return;
        }
        Integer maxBytes = readIntAnnotationValue(snapshot, "maximumBytes");
        if (maxBytes != null && maxBytes < 0) {
            error(
                    param,
                    "portal boundary "
                            + ctx.getPath()
                            + ": portal input snapshot maximumBytes must not be negative");
        }
    }

    private void validateType(
            TypeMirror type,
            Role role,
            BoundaryTypes.PathContext ctx,
            Set<String> stack,
            int depth,
            Element anchor) {
        if (depth > MAX_SCHEMA_DEPTH) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": schema nesting exceeds "
                            + MAX_SCHEMA_DEPTH
                            + " levels");
            return;
        }
        TypeKind kind = type.getKind();
        if (kind.isPrimitive() || kind == TypeKind.VOID) {
            delegateToBoundaryTypes(primitiveClass(kind), role, ctx, anchor);
            return;
        }
        if (type instanceof ArrayType arrayType) {
            validateArrayType(arrayType, role, ctx, anchor);
            return;
        }
        if (type instanceof DeclaredType declared
                && declared.asElement() instanceof TypeElement typeElement) {
            validateDeclaredType(declared, typeElement, role, ctx, stack, depth, anchor);
            return;
        }
        error(
                anchor,
                "portal boundary " + ctx.getPath() + ": unsupported boundary type " + type);
    }

    private void validateArrayType(
            ArrayType arrayType, Role role, BoundaryTypes.PathContext ctx, Element anchor) {
        Class<?> arrayClass = primitiveArrayClass(arrayType.getComponentType().getKind());
        if (arrayClass == null) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": unsupported array type "
                            + arrayType
                            + "; only primitive byte[], int[], long[], float[], and double[] are supported");
            return;
        }
        delegateToBoundaryTypes(arrayClass, role, ctx, anchor);
    }

    private void validateDeclaredType(
            DeclaredType declared,
            TypeElement typeElement,
            Role role,
            BoundaryTypes.PathContext ctx,
            Set<String> stack,
            int depth,
            Element anchor) {
        String qualifiedName = typeElement.getQualifiedName().toString();
        String binaryName = processingEnv.getElementUtils().getBinaryName(typeElement).toString();
        if (SINGLE_ARG_CONTAINERS.contains(qualifiedName)) {
            validateSingleArgContainer(declared, qualifiedName, ctx, stack, depth, anchor);
            return;
        }
        if (qualifiedName.equals("java.util.Map")) {
            validateMapType(declared, ctx, stack, depth, anchor);
            return;
        }
        Class<?> runtimeClass = tryLoadKnownClass(binaryName);
        if (runtimeClass != null) {
            delegateToBoundaryTypes(runtimeClass, role, ctx, anchor);
            return;
        }
        if (role == Role.RESULT && binaryName.equals(BoundaryTypes.READ_FD)) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": Capability.ReadFd is supported only as a direct inbound parameter");
            return;
        }
        validateSourceDefinedType(typeElement, ctx, stack, depth, anchor);
    }

    private void validateSingleArgContainer(
            DeclaredType declared,
            String containerName,
            BoundaryTypes.PathContext ctx,
            Set<String> stack,
            int depth,
            Element anchor) {
        List<? extends TypeMirror> args = declared.getTypeArguments();
        if (args.size() != 1) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": "
                            + containerName
                            + " must have exactly one type argument");
            return;
        }
        TypeMirror elementArg = args.get(0);
        if (hasNullableAnnotation(elementArg)) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": nullable generic type arguments are forbidden in "
                            + containerName);
            return;
        }
        BoundaryTypes.PathContext nextCtx =
                containerName.equals("java.util.Optional") ? ctx.field("value") : ctx.element();
        validateType(elementArg, Role.VALUE, nextCtx, stack, depth + 1, anchor);
    }

    private void validateMapType(
            DeclaredType declared,
            BoundaryTypes.PathContext ctx,
            Set<String> stack,
            int depth,
            Element anchor) {
        List<? extends TypeMirror> args = declared.getTypeArguments();
        if (args.size() != 2) {
            error(
                    anchor,
                    "portal boundary " + ctx.getPath() + ": Map must have key and value type arguments");
            return;
        }
        TypeMirror keyArg = args.get(0);
        TypeMirror valueArg = args.get(1);
        if (hasNullableAnnotation(keyArg) || hasNullableAnnotation(valueArg)) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": nullable generic type arguments are forbidden in Map");
            return;
        }
        validateMapKey(keyArg, ctx.mapKey(), anchor);
        validateType(valueArg, Role.VALUE, ctx.mapValue(), stack, depth + 1, anchor);
    }

    private void validateMapKey(
            TypeMirror keyArg, BoundaryTypes.PathContext keyCtx, Element anchor) {
        Class<?> loadedKey = tryLoadTypeMirrorAsClass(keyArg);
        if (loadedKey != null) {
            ParameterizedType probeMap = new SimpleParameterizedType(Map.class, loadedKey, String.class);
            delegateToBoundaryTypes(probeMap, Role.VALUE, keyCtx, anchor);
            return;
        }
        if (keyArg instanceof DeclaredType declared
                && declared.asElement() instanceof TypeElement te
                && te.getKind() == ElementKind.ENUM) {
            return;
        }
        error(
                anchor,
                "portal boundary "
                        + keyCtx.getPath()
                        + ": map key "
                        + keyArg
                        + " requires a built-in value scalar or enum");
    }

    private void validateSourceDefinedType(
            TypeElement typeElement,
            BoundaryTypes.PathContext ctx,
            Set<String> stack,
            int depth,
            Element anchor) {
        String binaryName = processingEnv.getElementUtils().getBinaryName(typeElement).toString();
        if (typeElement.getKind() == ElementKind.ENUM) {
            return;
        }
        if (!hasValidStructuredVisibility(typeElement, ctx, anchor)) {
            return;
        }
        if (!typeElement.getTypeParameters().isEmpty()) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": generic structured type "
                            + binaryName
                            + " is forbidden");
            return;
        }
        if (!stack.add(binaryName)) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": forbids recursive type "
                            + binaryName);
            return;
        }
        try {
            if (typeElement.getModifiers().contains(Modifier.SEALED)) {
                validateSealedType(typeElement, ctx, stack, depth, anchor);
            } else if (typeElement.getKind() == ElementKind.RECORD) {
                validateRecordType(typeElement, ctx, stack, depth, anchor);
            } else if (isEmptyObject(typeElement)) {
                // Valid empty Kotlin object / singleton marker type.
            } else if (typeElement.getKind() == ElementKind.CLASS) {
                validatePojoType(typeElement, ctx, stack, depth, anchor);
            } else {
                error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": unsupported type "
                                + binaryName
                                + " (expected record, concrete class, enum, empty object, or sealed hierarchy)");
            }
        } finally {
            stack.remove(binaryName);
        }
    }

    private void validateSealedType(
            TypeElement sealed,
            BoundaryTypes.PathContext ctx,
            Set<String> stack,
            int depth,
            Element anchor) {
        List<? extends TypeMirror> permitted = sealed.getPermittedSubclasses();
        if (permitted.isEmpty()) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": sealed type "
                            + sealed.getQualifiedName()
                            + " has no permitted subclasses");
            return;
        }
        for (TypeMirror subMirror : permitted) {
            if (!(subMirror instanceof DeclaredType subDeclared)
                    || !(subDeclared.asElement() instanceof TypeElement sub)) {
                error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": unsupported permitted subtype "
                                + subMirror);
                continue;
            }
            Set<Modifier> mods = sub.getModifiers();
            if (mods.contains(Modifier.NON_SEALED)
                    || (!mods.contains(Modifier.SEALED)
                            && !mods.contains(Modifier.FINAL)
                            && sub.getKind() != ElementKind.ENUM)) {
                error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": sealed subtype "
                                + sub.getQualifiedName()
                                + " must be final, enum, or sealed");
                continue;
            }
            validateSourceDefinedType(
                    sub, ctx.field(sub.getSimpleName().toString()), stack, depth + 1, anchor);
        }
    }

    private void validateRecordType(
            TypeElement record,
            BoundaryTypes.PathContext ctx,
            Set<String> stack,
            int depth,
            Element anchor) {
        List<? extends RecordComponentElement> components = record.getRecordComponents();
        if (components.isEmpty()) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": structured boundary record "
                            + record.getQualifiedName()
                            + " must have at least one component");
            return;
        }
        for (RecordComponentElement component : components) {
            validateType(
                    component.asType(),
                    Role.VALUE,
                    ctx.field(component.getSimpleName().toString()),
                    stack,
                    depth + 1,
                    anchor);
        }
    }

    private void validatePojoType(
            TypeElement pojo,
            BoundaryTypes.PathContext ctx,
            Set<String> stack,
            int depth,
            Element anchor) {
        if (pojo.getModifiers().contains(Modifier.ABSTRACT)) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": abstract class "
                            + pojo.getQualifiedName()
                            + " is forbidden (use sealed or final concrete type)");
            return;
        }
        List<ExecutableElement> publicCtors =
                pojo.getEnclosedElements().stream()
                        .filter(e -> e.getKind() == ElementKind.CONSTRUCTOR)
                        .map(ExecutableElement.class::cast)
                        .filter(ctor -> ctor.getModifiers().contains(Modifier.PUBLIC))
                        .toList();
        if (publicCtors.size() != 1 || publicCtors.get(0).getParameters().isEmpty()) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": structured class "
                            + pojo.getQualifiedName()
                            + " must expose exactly one non-empty public constructor");
            return;
        }
        for (VariableElement param : publicCtors.get(0).getParameters()) {
            validateType(
                    param.asType(),
                    Role.VALUE,
                    ctx.field(param.getSimpleName().toString()),
                    stack,
                    depth + 1,
                    anchor);
        }
    }

    private boolean hasValidStructuredVisibility(
            TypeElement typeElement, BoundaryTypes.PathContext ctx, Element anchor) {
        if (!typeElement.getModifiers().contains(Modifier.PUBLIC)) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": type "
                            + typeElement.getQualifiedName()
                            + " must be public");
            return false;
        }
        NestingKind nesting = typeElement.getNestingKind();
        if (nesting == NestingKind.ANONYMOUS || nesting == NestingKind.LOCAL) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": local or anonymous type "
                            + typeElement.getQualifiedName()
                            + " is forbidden");
            return false;
        }
        if (nesting == NestingKind.MEMBER
                && typeElement.getKind() == ElementKind.CLASS
                && !typeElement.getModifiers().contains(Modifier.STATIC)) {
            error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": non-static inner class "
                            + typeElement.getQualifiedName()
                            + " is forbidden");
            return false;
        }
        return true;
    }

    private boolean isEmptyObject(TypeElement typeElement) {
        if (typeElement.getKind() != ElementKind.CLASS
                || !typeElement.getModifiers().contains(Modifier.FINAL)) {
            return false;
        }
        boolean hasInstance = false;
        for (Element enclosed : typeElement.getEnclosedElements()) {
            if (enclosed.getKind() == ElementKind.FIELD) {
                Set<Modifier> mods = enclosed.getModifiers();
                if (!mods.contains(Modifier.STATIC)) {
                    return false;
                }
                if (enclosed.getSimpleName().contentEquals("INSTANCE")
                        && mods.contains(Modifier.PUBLIC)
                        && mods.contains(Modifier.FINAL)
                        && enclosed.asType() instanceof DeclaredType ft
                        && ft.asElement().equals(typeElement)) {
                    hasInstance = true;
                }
            }
        }
        return hasInstance;
    }

    private void delegateToBoundaryTypes(
            Type runtimeType, Role role, BoundaryTypes.PathContext ctx, Element anchor) {
        try {
            switch (role) {
                case PARAMETER -> {
                    var _ =
                            BoundaryTypes.INSTANCE.kindOfParameter(
                                    runtimeType,
                                    ctx,
                                    null,
                                    BoundaryTypes.AnnotationNullableInspector.INSTANCE,
                                    Collections.emptyMap());
                }
                case RESULT -> {
                    var _ =
                            BoundaryTypes.INSTANCE.kindOfResult(
                                    runtimeType,
                                    ctx,
                                    BoundaryTypes.AnnotationNullableInspector.INSTANCE,
                                    Collections.emptyMap());
                }
                case VALUE -> {
                    var _ =
                            BoundaryTypes.INSTANCE.kindOfValue(
                                    runtimeType,
                                    ctx,
                                    new HashSet<>(),
                                    BoundaryTypes.AnnotationNullableInspector.INSTANCE,
                                    Collections.emptyMap());
                }
            }
        } catch (IllegalArgumentException rejected) {
            error(anchor, rejected.getMessage());
        }
    }

    private Class<?> tryLoadTypeMirrorAsClass(TypeMirror mirror) {
        TypeKind kind = mirror.getKind();
        if (kind.isPrimitive()) {
            return primitiveClass(kind);
        }
        if (mirror instanceof ArrayType arrayType) {
            return primitiveArrayClass(arrayType.getComponentType().getKind());
        }
        if (mirror instanceof DeclaredType declared
                && declared.asElement() instanceof TypeElement te) {
            String binaryName = processingEnv.getElementUtils().getBinaryName(te).toString();
            return tryLoadKnownClass(binaryName);
        }
        return null;
    }

    private Class<?> tryLoadKnownClass(String binaryName) {
        if (!binaryName.startsWith("java.") && !binaryName.startsWith("io.mazewall.portal.")) {
            return null;
        }
        try {
            return Class.forName(binaryName, false, PortalContractProcessor.class.getClassLoader());
        } catch (ClassNotFoundException ignored) {
            return null;
        }
    }

    private Class<?> primitiveClass(TypeKind kind) {
        return switch (kind) {
            case BOOLEAN -> boolean.class;
            case BYTE -> byte.class;
            case SHORT -> short.class;
            case INT -> int.class;
            case LONG -> long.class;
            case FLOAT -> float.class;
            case DOUBLE -> double.class;
            case CHAR -> char.class;
            case VOID -> void.class;
            default -> throw new IllegalArgumentException("Unexpected primitive kind: " + kind);
        };
    }

    private Class<?> primitiveArrayClass(TypeKind componentKind) {
        return switch (componentKind) {
            case BYTE -> byte[].class;
            case INT -> int[].class;
            case LONG -> long[].class;
            case FLOAT -> float[].class;
            case DOUBLE -> double[].class;
            default -> null;
        };
    }

    private AnnotationMirror findAnnotation(Element element, String qualifiedName) {
        for (AnnotationMirror mirror : element.getAnnotationMirrors()) {
            if (mirror.getAnnotationType().asElement() instanceof TypeElement te
                    && te.getQualifiedName().contentEquals(qualifiedName)) {
                return mirror;
            }
        }
        return null;
    }

    private boolean hasNullableAnnotation(TypeMirror mirror) {
        for (AnnotationMirror annotation : mirror.getAnnotationMirrors()) {
            if (annotation.getAnnotationType().asElement() instanceof TypeElement te
                    && NULLABLE_ANNOTATIONS.contains(te.getQualifiedName().toString())) {
                return true;
            }
        }
        return false;
    }

    private Integer readIntAnnotationValue(AnnotationMirror mirror, String memberName) {
        for (Map.Entry<? extends ExecutableElement, ? extends AnnotationValue> entry :
                processingEnv.getElementUtils().getElementValuesWithDefaults(mirror).entrySet()) {
            if (entry.getKey().getSimpleName().contentEquals(memberName)
                    && entry.getValue().getValue() instanceof Integer value) {
                return value;
            }
        }
        return null;
    }

    private void error(Element element, String message) {
        processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR, message, element);
    }

    private enum Role {
        PARAMETER,
        RESULT,
        VALUE
    }

    private record SimpleParameterizedType(Type rawType, Type... typeArgs)
            implements ParameterizedType {
        @Override
        public Type[] getActualTypeArguments() {
            return typeArgs.clone();
        }

        @Override
        public Type getRawType() {
            return rawType;
        }

        @Override
        public Type getOwnerType() {
            return null;
        }
    }
}
