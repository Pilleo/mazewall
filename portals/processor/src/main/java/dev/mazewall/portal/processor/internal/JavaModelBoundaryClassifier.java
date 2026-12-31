// @ref: docs/architecture/portals.md
package dev.mazewall.portal.processor.internal;

import dev.mazewall.portal.spi.schema.BoundaryTypeName;
import dev.mazewall.portal.spi.schema.BoundaryTypes;
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind;
import dev.mazewall.portal.spi.schema.BoundaryTypes.PathContext;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import javax.lang.model.element.AnnotationMirror;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.NestingKind;
import javax.lang.model.element.PackageElement;
import javax.lang.model.element.RecordComponentElement;
import javax.lang.model.element.TypeElement;
import javax.lang.model.element.VariableElement;
import javax.lang.model.type.ArrayType;
import javax.lang.model.type.DeclaredType;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.type.WildcardType;
import javax.lang.model.util.Elements;
import javax.lang.model.util.Types;

/**
 * Classifies JSR-269 {@link TypeMirror} graphs into shared {@link BoundaryTypes.Kind} descriptors
 * with exact parity against {@code BoundaryTypes} / {@code RuntimeSchemaCompiler}, including all 8
 * {@link BoundaryTypes#NULLABLE_ANNOTATION_NAMES}, {@code $} binary-name sealed sorting, and
 * checked-throws DTO constructor rejection.
 */
public final class JavaModelBoundaryClassifier {
    private static final int MAX_SCHEMA_DEPTH = 32;
    private static final Pattern SYNTHETIC_ARG_NAME = Pattern.compile("arg\\d+");
    private static final String KOTLIN_METADATA = "kotlin.Metadata";
    public static final String PORTAL_HANDLE = "dev.mazewall.portal.PortalHandle";
    public static final String PORTAL_CALLBACK = "dev.mazewall.portal.PortalCallback";

    private static final Map<String, Kind.Value> SCALAR_CLASS_KINDS =
            Map.ofEntries(
                    Map.entry("java.lang.Boolean", Kind.BooleanT.INSTANCE),
                    Map.entry("java.lang.Byte", Kind.ByteT.INSTANCE),
                    Map.entry("java.lang.Short", Kind.ShortT.INSTANCE),
                    Map.entry("java.lang.Integer", Kind.IntT.INSTANCE),
                    Map.entry("java.lang.Long", Kind.LongT.INSTANCE),
                    Map.entry("java.lang.Float", Kind.FloatT.INSTANCE),
                    Map.entry("java.lang.Double", Kind.DoubleT.INSTANCE),
                    Map.entry("java.lang.Character", Kind.CharT.INSTANCE),
                    Map.entry("java.lang.String", Kind.StringT.INSTANCE),
                    Map.entry("java.util.UUID", Kind.UuidT.INSTANCE),
                    Map.entry("java.time.Instant", Kind.InstantT.INSTANCE),
                    Map.entry("java.time.LocalDate", Kind.LocalDateT.INSTANCE),
                    Map.entry("java.time.LocalTime", Kind.LocalTimeT.INSTANCE),
                    Map.entry("java.time.LocalDateTime", Kind.LocalDateTimeT.INSTANCE),
                    Map.entry("java.time.OffsetDateTime", Kind.OffsetDateTimeT.INSTANCE),
                    Map.entry("java.time.ZonedDateTime", Kind.ZonedDateTimeT.INSTANCE),
                    Map.entry("java.time.Duration", Kind.DurationT.INSTANCE),
                    Map.entry("java.time.Period", Kind.PeriodT.INSTANCE),
                    Map.entry("java.net.URI", Kind.UriT.INSTANCE),
                    Map.entry("java.math.BigDecimal", Kind.BigDecimalT.INSTANCE),
                    Map.entry("java.math.BigInteger", Kind.BigIntegerT.INSTANCE));

    private final Elements elements;
    private final Types types;
    private final ErrorSink errors;
    private final CallbackClassifier callbackClassifier;
    private final HandleClassifier handleClassifier;
    private final TypeMirror inputStreamType;
    private final TypeMirror pathType;
    private final TypeMirror fileType;
    private final TypeMirror runtimeExceptionType;
    private final TypeMirror errorType;

    /** Diagnostic collector reporting compile-time errors anchored to offending JSR-269 elements. */
    @FunctionalInterface
    public interface ErrorSink {
        void error(Element anchor, String message);
    }

    /** Optional hook classifying direct {@code @PortalCallback} parameter interfaces. */
    @FunctionalInterface
    public interface CallbackClassifier {
        Kind.CallbackT classify(
                TypeElement callbackInterface,
                PathContext ctx,
                JavaModelBoundaryClassifier classifier,
                Element anchor);
    }

    /** Optional hook classifying direct {@code @PortalHandle} return interfaces. */
    @FunctionalInterface
    public interface HandleClassifier {
        Kind.HandleT classify(
                TypeElement handleInterface,
                PathContext ctx,
                JavaModelBoundaryClassifier classifier,
                Element anchor);
    }

    public JavaModelBoundaryClassifier(Elements elements, Types types, ErrorSink errors) {
        this(elements, types, errors, null, null);
    }

    public JavaModelBoundaryClassifier(
            Elements elements,
            Types types,
            ErrorSink errors,
            CallbackClassifier callbackClassifier,
            HandleClassifier handleClassifier) {
        this.elements = elements;
        this.types = types;
        this.errors = errors;
        this.callbackClassifier = callbackClassifier;
        this.handleClassifier = handleClassifier;
        this.inputStreamType = lookupType("java.io.InputStream");
        this.pathType = lookupType("java.nio.file.Path");
        this.fileType = lookupType("java.io.File");
        this.runtimeExceptionType = lookupType("java.lang.RuntimeException");
        this.errorType = lookupType("java.lang.Error");
    }

    public ErrorSink errorSink() {
        return errors;
    }

    private TypeMirror lookupType(String canonicalName) {
        TypeElement te = elements.getTypeElement(canonicalName);
        return te != null ? te.asType() : null;
    }

    public Kind.Parameter classifyParameter(
            TypeMirror type, PathContext ctx, Integer snapshotMaxBytes, Element anchor) {
        if (snapshotMaxBytes != null) {
            if (!isExactType(type, "java.io.InputStream")) {
                errors.error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": @PortalInputSnapshotAdapter is supported only on an InputStream parameter");
                return null;
            }
            if (snapshotMaxBytes < 0) {
                errors.error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": portal input snapshot maximumBytes must not be negative");
                return null;
            }
            return new Kind.InputSnapshot(snapshotMaxBytes);
        }
        String binaryName = declaredBinaryName(type);
        if (BoundaryTypes.READ_FD.equals(binaryName)) {
            return Kind.ReadFd.INSTANCE;
        }
        if (BoundaryTypes.PORTAL_BLOB.equals(binaryName)) {
            return Kind.Blob.INSTANCE;
        }
        if (type instanceof DeclaredType dt && dt.asElement() instanceof TypeElement te) {
            if (hasAnnotationNamed(te, PORTAL_HANDLE)) {
                errors.error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": @PortalHandle type "
                                + binaryName
                                + " is supported only as a direct non-null return type of a root service method");
                return null;
            }
            if (hasAnnotationNamed(te, PORTAL_CALLBACK)) {
                if (!dt.getTypeArguments().isEmpty() || !te.getTypeParameters().isEmpty()) {
                    errors.error(
                            anchor,
                            "portal boundary "
                                    + ctx.getPath()
                                    + ": generic @PortalCallback interface "
                                    + binaryName
                                    + " is not supported");
                    return null;
                }
                if (callbackClassifier != null) {
                    return callbackClassifier.classify(te, ctx, this, anchor);
                }
                errors.error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": @PortalCallback type "
                                + binaryName
                                + " is not supported in this context");
                return null;
            }
        }
        return classifyValue(type, ctx, new HashSet<>(), anchor);
    }

    public Kind.Result classifyResult(TypeMirror type, PathContext ctx, Element anchor) {
        if (type.getKind() == TypeKind.VOID || isExactType(type, "java.lang.Void")) {
            return Kind.UnitT.INSTANCE;
        }
        String binaryName = declaredBinaryName(type);
        if (BoundaryTypes.READ_FD.equals(binaryName)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": Capability.ReadFd is supported only as a direct inbound parameter");
            return null;
        }
        if (BoundaryTypes.PORTAL_BLOB.equals(binaryName)) {
            return Kind.Blob.INSTANCE;
        }
        if (type instanceof DeclaredType dt && dt.asElement() instanceof TypeElement te) {
            if (hasAnnotationNamed(te, PORTAL_CALLBACK)) {
                errors.error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": @PortalCallback type "
                                + binaryName
                                + " is supported only as a direct non-null parameter");
                return null;
            }
            if (hasAnnotationNamed(te, PORTAL_HANDLE)) {
                if (!dt.getTypeArguments().isEmpty() || !te.getTypeParameters().isEmpty()) {
                    errors.error(
                            anchor,
                            "portal boundary "
                                    + ctx.getPath()
                                    + ": generic @PortalHandle interface "
                                    + binaryName
                                    + " is not supported");
                    return null;
                }
                if (handleClassifier != null) {
                    return handleClassifier.classify(te, ctx, this, anchor);
                }
                errors.error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": @PortalHandle type "
                                + binaryName
                                + " is not supported in this context");
                return null;
            }
        }
        return classifyValue(type, ctx, new HashSet<>(), anchor);
    }

    public Kind.Value classifyValue(
            TypeMirror type, PathContext ctx, Set<String> stack, Element anchor) {
        if (ctx.getFields().size() > MAX_SCHEMA_DEPTH) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": schema nesting exceeds "
                            + MAX_SCHEMA_DEPTH
                            + " levels");
            return null;
        }
        TypeKind kind = type.getKind();
        if (kind.isPrimitive()) {
            return primitiveKind(kind);
        }
        if (kind == TypeKind.VOID) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": Unit/Void is supported only as a method return type");
            return null;
        }
        if (type instanceof ArrayType arrayType) {
            return classifyArray(arrayType, ctx, anchor);
        }
        if (type instanceof WildcardType wildcard) {
            if (wildcard.getSuperBound() == null && wildcard.getExtendsBound() != null) {
                return classifyValue(wildcard.getExtendsBound(), ctx, stack, anchor);
            }
            errors.error(
                    anchor,
                    "portal boundary " + ctx.getPath() + ": forbids wildcard type " + type);
            return null;
        }
        if (type instanceof DeclaredType declared
                && declared.asElement() instanceof TypeElement te) {
            return classifyDeclaredValue(declared, te, ctx, stack, anchor);
        }
        errors.error(
                anchor,
                "portal boundary " + ctx.getPath() + ": unsupported boundary type " + type);
        return null;
    }

    private Kind.Value classifyArray(ArrayType arrayType, PathContext ctx, Element anchor) {
        return switch (arrayType.getComponentType().getKind()) {
            case BYTE -> Kind.BytesT.INSTANCE;
            case INT -> Kind.IntArrayT.INSTANCE;
            case LONG -> Kind.LongArrayT.INSTANCE;
            case FLOAT -> Kind.FloatArrayT.INSTANCE;
            case DOUBLE -> Kind.DoubleArrayT.INSTANCE;
            default -> {
                errors.error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": forbids array type "
                                + arrayType
                                + "; only byte[], int[], long[], float[], and double[] are allowed");
                yield null;
            }
        };
    }

    private Kind.Value classifyDeclaredValue(
            DeclaredType declared,
            TypeElement te,
            PathContext ctx,
            Set<String> stack,
            Element anchor) {
        String binaryName = elements.getBinaryName(te).toString();
        String qualifiedName = te.getQualifiedName().toString();
        if ("java.lang.Void".equals(qualifiedName)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": Unit/Void is supported only as a method return type");
            return null;
        }
        if (BoundaryTypes.READ_FD.equals(binaryName)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": Capability.ReadFd is supported only as a direct inbound parameter");
            return null;
        }
        if (BoundaryTypes.PORTAL_BLOB.equals(binaryName)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": PortalBlob is supported only as a direct parameter or direct return type");
            return null;
        }
        if (hasAnnotationNamed(te, PORTAL_HANDLE)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": @PortalHandle type "
                            + binaryName
                            + " is supported only as a direct non-null return type of a root service method");
            return null;
        }
        if (hasAnnotationNamed(te, PORTAL_CALLBACK)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": @PortalCallback type "
                            + binaryName
                            + " is supported only as a direct non-null parameter");
            return null;
        }
        Kind.Value scalar = SCALAR_CLASS_KINDS.get(qualifiedName);
        if (scalar != null) {
            return scalar;
        }
        if ("java.util.List".equals(qualifiedName)) {
            return classifySingleArgContainer(declared, qualifiedName, ctx, stack, anchor);
        }
        if ("java.util.Set".equals(qualifiedName)) {
            return classifySingleArgContainer(declared, qualifiedName, ctx, stack, anchor);
        }
        if ("java.util.Optional".equals(qualifiedName)) {
            return classifySingleArgContainer(declared, qualifiedName, ctx, stack, anchor);
        }
        if ("java.util.Map".equals(qualifiedName)) {
            return classifyMap(declared, ctx, stack, anchor);
        }
        if (!declared.getTypeArguments().isEmpty()) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": forbids generic type "
                            + declared
                            + "; only List<T>, Set<T>, Optional<T>, and Map<K,V> are supported");
            return null;
        }
        if (te.getKind() == ElementKind.ENUM) {
            return classifyEnum(te);
        }
        if (te.getModifiers().contains(Modifier.SEALED)) {
            return classifySealed(te, ctx, stack, anchor);
        }
        if (isEmptyObject(te)) {
            if (!validateVisibility(te, ctx, anchor)) {
                return null;
            }
            return new Kind.EmptyObjectT(boundaryTypeName(elements, te));
        }
        return classifyStructured(te, ctx, stack, anchor);
    }

    private Kind.Value classifySingleArgContainer(
            DeclaredType declared,
            String containerName,
            PathContext ctx,
            Set<String> stack,
            Element anchor) {
        List<? extends TypeMirror> args = declared.getTypeArguments();
        if (args.size() != 1) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": "
                            + containerName
                            + " must have exactly one type argument");
            return null;
        }
        TypeMirror elemArg = args.get(0);
        if (hasNullableTypeAnnotation(elemArg) || hasNullableTypeArgument(elemArg)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": nullable generic type arguments are forbidden in "
                            + containerName);
            return null;
        }
        PathContext nextCtx =
                "java.util.Optional".equals(containerName) ? ctx.field("value") : ctx.element();
        Kind.Value elemKind = classifyValue(elemArg, nextCtx, stack, anchor);
        if (elemKind == null) {
            return null;
        }
        return switch (containerName) {
            case "java.util.List" -> new Kind.ListT(elemKind);
            case "java.util.Set" -> new Kind.SetT(elemKind);
            case "java.util.Optional" -> new Kind.OptionalT(elemKind);
            default -> throw new IllegalStateException("Unexpected container: " + containerName);
        };
    }

    private Kind.Value classifyMap(
            DeclaredType declared, PathContext ctx, Set<String> stack, Element anchor) {
        List<? extends TypeMirror> args = declared.getTypeArguments();
        if (args.size() != 2) {
            errors.error(
                    anchor,
                    "portal boundary " + ctx.getPath() + ": Map must have key and value type arguments");
            return null;
        }
        TypeMirror keyArg = args.get(0);
        TypeMirror valArg = args.get(1);
        if (hasNullableTypeAnnotation(keyArg)
                || hasNullableTypeArgument(keyArg)
                || hasNullableTypeAnnotation(valArg)
                || hasNullableTypeArgument(valArg)) {
            errors.error(
                    anchor,
                    "portal boundary " + ctx.getPath() + ": nullable generic type arguments are forbidden in Map");
            return null;
        }
        Kind.Value keyKind = classifyMapKey(keyArg);
        if (keyKind == null) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.mapKey().getPath()
                            + ": map key "
                            + keyArg
                            + " requires a built-in value scalar or enum");
            return null;
        }
        Kind.Value valueKind = classifyValue(valArg, ctx.mapValue(), stack, anchor);
        if (valueKind == null) {
            return null;
        }
        return new Kind.MapT(keyKind, valueKind);
    }

    private Kind.Value classifyMapKey(TypeMirror keyArg) {
        TypeMirror effective = unwrapCovariantWildcard(keyArg);
        if (effective == null || !(effective instanceof DeclaredType dt)) {
            return null;
        }
        if (!(dt.asElement() instanceof TypeElement te)) {
            return null;
        }
        String qualifiedName = te.getQualifiedName().toString();
        Kind.Value scalar = SCALAR_CLASS_KINDS.get(qualifiedName);
        if (scalar != null) {
            return scalar;
        }
        if (te.getKind() == ElementKind.ENUM) {
            return classifyEnum(te);
        }
        return null;
    }

    private Kind.EnumT classifyEnum(TypeElement te) {
        List<String> constants = new ArrayList<>();
        for (Element enclosed : te.getEnclosedElements()) {
            if (enclosed.getKind() == ElementKind.ENUM_CONSTANT) {
                constants.add(enclosed.getSimpleName().toString());
            }
        }
        constants.sort(Comparator.naturalOrder());
        return new Kind.EnumT(boundaryTypeName(elements, te), List.copyOf(constants));
    }

    private Kind.Value classifySealed(
            TypeElement sealed, PathContext ctx, Set<String> stack, Element anchor) {
        if (!validateVisibility(sealed, ctx, anchor)) {
            return null;
        }
        String binaryName = elements.getBinaryName(sealed).toString();
        if (!sealed.getTypeParameters().isEmpty()) {
            errors.error(
                    anchor,
                    "portal boundary " + ctx.getPath() + ": generic structured type " + binaryName + " is forbidden");
            return null;
        }
        if (!stack.add(binaryName)) {
            errors.error(
                    anchor,
                    "portal boundary " + ctx.getPath() + ": forbids recursive type " + binaryName);
            return null;
        }
        try {
            List<? extends TypeMirror> permittedMirrors = sealed.getPermittedSubclasses();
            if (permittedMirrors.isEmpty()) {
                errors.error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": sealed type "
                                + binaryName
                                + " has no permitted subclasses");
                return null;
            }
            List<TypeElement> permitted = new ArrayList<>(permittedMirrors.size());
            boolean invalid = false;
            for (TypeMirror subMirror : permittedMirrors) {
                if (!(subMirror instanceof DeclaredType subDeclared)
                        || !(subDeclared.asElement() instanceof TypeElement sub)) {
                    errors.error(
                            anchor,
                            "portal boundary "
                                    + ctx.getPath()
                                    + ": unsupported permitted subtype "
                                    + subMirror);
                    invalid = true;
                    continue;
                }
                permitted.add(sub);
            }
            if (invalid) {
                return null;
            }
            // Sort by JVM binary name ('$' separator), matching BoundaryTypeKinds.kt.
            permitted.sort(Comparator.comparing(sub -> elements.getBinaryName(sub).toString()));
            Set<String> seenLeaves = new HashSet<>();
            List<Kind.Subtype> subtypes = new ArrayList<>(permitted.size());
            for (int tag = 0; tag < permitted.size(); tag++) {
                TypeElement sub = permitted.get(tag);
                String subBinary = elements.getBinaryName(sub).toString();
                if (sub.equals(sealed)) {
                    errors.error(
                            anchor,
                            "portal boundary " + ctx.getPath() + ": sealed type " + binaryName + " cannot permit itself");
                    invalid = true;
                    continue;
                }
                Set<Modifier> mods = sub.getModifiers();
                if (mods.contains(Modifier.NON_SEALED)
                        || (!mods.contains(Modifier.SEALED)
                                && !mods.contains(Modifier.FINAL)
                                && sub.getKind() != ElementKind.ENUM)) {
                    errors.error(
                            anchor,
                            "portal boundary "
                                    + ctx.getPath()
                                    + ": sealed subtype "
                                    + subBinary
                                    + " must be final, enum, or sealed");
                    invalid = true;
                    continue;
                }
                Kind.Value subKind =
                        classifyDeclaredValue(
                                (DeclaredType) sub.asType(),
                                sub,
                                ctx.field(sub.getSimpleName().toString()),
                                stack,
                                anchor);
                if (subKind == null) {
                    invalid = true;
                    continue;
                }
                if (!(subKind instanceof Kind.RecordT
                        || subKind instanceof Kind.EmptyObjectT
                        || subKind instanceof Kind.EnumT
                        || subKind instanceof Kind.SealedT)) {
                    errors.error(
                            anchor,
                            "portal boundary "
                                    + ctx.getPath()
                                    + ": unsupported sealed subtype kind "
                                    + subKind
                                    + " for "
                                    + subBinary);
                    invalid = true;
                    continue;
                }
                for (String leaf : leafTypeNames(subKind)) {
                    if (!seenLeaves.add(leaf)) {
                        errors.error(
                                anchor,
                                "portal boundary "
                                        + ctx.getPath()
                                        + ": sealed type "
                                        + binaryName
                                        + " has overlapping subtype "
                                        + leaf);
                        invalid = true;
                    }
                }
                subtypes.add(new Kind.Subtype(tag, subKind));
            }
            if (invalid) {
                return null;
            }
            return new Kind.SealedT(boundaryTypeName(elements, sealed), List.copyOf(subtypes));
        } finally {
            stack.remove(binaryName);
        }
    }

    private static List<String> leafTypeNames(Kind.Value kind) {
        if (kind instanceof Kind.RecordT rec) {
            return List.of(rec.getTypeName().getBinaryName());
        }
        if (kind instanceof Kind.EmptyObjectT obj) {
            return List.of(obj.getTypeName().getBinaryName());
        }
        if (kind instanceof Kind.EnumT en) {
            return List.of(en.getTypeName().getBinaryName());
        }
        if (kind instanceof Kind.SealedT sealed) {
            List<String> out = new ArrayList<>();
            for (Kind.Subtype sub : sealed.getSubtypes()) {
                out.addAll(leafTypeNames(sub.getKind()));
            }
            return out;
        }
        return List.of();
    }

    private Kind.Value classifyStructured(
            TypeElement te, PathContext ctx, Set<String> stack, Element anchor) {
        String binaryName = elements.getBinaryName(te).toString();
        if (!validateStructuredType(te, binaryName, ctx, anchor)) {
            return null;
        }
        if (!te.getTypeParameters().isEmpty()) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": generic structured type "
                            + binaryName
                            + " is forbidden");
            return null;
        }
        if (!stack.add(binaryName)) {
            errors.error(
                    anchor,
                    "portal boundary " + ctx.getPath() + ": forbids recursive type " + binaryName);
            return null;
        }
        try {
            if (te.getKind() == ElementKind.RECORD) {
                return classifyRecord(te, binaryName, ctx, stack, anchor);
            }
            return classifyPojo(te, binaryName, ctx, stack, anchor);
        } finally {
            stack.remove(binaryName);
        }
    }

    private boolean validateStructuredType(
            TypeElement te, String binaryName, PathContext ctx, Element anchor) {
        TypeMirror raw = types.erasure(te.asType());
        if (inputStreamType != null && types.isAssignable(raw, inputStreamType)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": forbids type "
                            + binaryName
                            + "; annotate with @PortalInputSnapshotAdapter or use PortalBlob");
            return false;
        }
        if ((pathType != null && types.isAssignable(raw, pathType))
                || (fileType != null && types.isAssignable(raw, fileType))) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": forbids type "
                            + binaryName
                            + "; use Capability.ReadFd + PortalGrantRoots instead of raw filesystem paths");
            return false;
        }
        if (binaryName.startsWith("java.time.")) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": forbids type "
                            + binaryName
                            + "; unsupported java.time type — register a PortalTypeAdapter");
            return false;
        }
        if (te.getKind() == ElementKind.INTERFACE || te.getKind() == ElementKind.ANNOTATION_TYPE) {
            errors.error(
                    anchor,
                    "portal boundary " + ctx.getPath() + ": forbids type " + binaryName);
            return false;
        }
        if (te.getModifiers().contains(Modifier.ABSTRACT)) {
            errors.error(
                    anchor,
                    "portal boundary " + ctx.getPath() + ": abstract DTO " + binaryName + " is not constructible");
            return false;
        }
        if (BoundaryTypes.isJdkForbiddenName(binaryName)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": forbids type "
                            + binaryName
                            + "; allowed: primitives, String, primitive arrays, standard value types, records/POJOs/sealed types of those, Capability.ReadFd");
            return false;
        }
        return validateVisibility(te, ctx, anchor);
    }

    private Kind.Value classifyRecord(
            TypeElement record, String binaryName, PathContext ctx, Set<String> stack, Element anchor) {
        List<? extends RecordComponentElement> components = record.getRecordComponents();
        if (components.isEmpty()) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": structured boundary record "
                            + binaryName
                            + " must have at least one component");
            return null;
        }
        ExecutableElement canonicalCtor = findRecordCanonicalConstructor(record, components);
        if (canonicalCtor == null || !canonicalCtor.getModifiers().contains(Modifier.PUBLIC)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": record "
                            + binaryName
                            + " must have a public canonical constructor");
            return null;
        }
        if (!rejectCheckedThrowsOnCtor(canonicalCtor, binaryName, ctx, anchor)) {
            return null;
        }
        List<Kind.Component> out = new ArrayList<>(components.size());
        boolean invalid = false;
        for (int i = 0; i < components.size(); i++) {
            RecordComponentElement comp = components.get(i);
            String name = comp.getSimpleName().toString();
            ExecutableElement accessor = comp.getAccessor();
            if (accessor == null || !accessor.getModifiers().contains(Modifier.PUBLIC)) {
                errors.error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": record "
                                + binaryName
                                + " component "
                                + name
                                + " has no public readable accessor");
                invalid = true;
                continue;
            }
            PathContext fieldCtx = ctx.field(name);
            VariableElement field = findDeclaredField(record, name);
            VariableElement ctorParam = canonicalCtor.getParameters().get(i);
            if (hasNullableTypeArgument(comp.asType())
                    || hasNullableTypeArgument(accessor.getReturnType())
                    || (field != null && hasNullableTypeArgument(field.asType()))
                    || hasNullableTypeArgument(ctorParam.asType())) {
                errors.error(
                        anchor,
                        "portal boundary "
                                + fieldCtx.getPath()
                                + ": nullable generic type arguments in DTO components are not supported");
                invalid = true;
                continue;
            }
            boolean nullable =
                    hasNullableOnElementOrType(comp)
                            || hasNullableOnElementOrType(accessor)
                            || hasNullableTypeAnnotation(accessor.getReturnType())
                            || (field != null && hasNullableOnElementOrType(field))
                            || hasNullableOnElementOrType(ctorParam);
            if (nullable && comp.asType().getKind().isPrimitive()) {
                errors.error(
                        anchor,
                        "portal boundary " + fieldCtx.getPath() + ": primitive component cannot be nullable");
                invalid = true;
                continue;
            }
            Kind.Value baseKind = classifyValue(comp.asType(), fieldCtx, stack, anchor);
            if (baseKind == null) {
                invalid = true;
                continue;
            }
            Kind.Value finalKind = nullable ? new Kind.NullableT(baseKind) : baseKind;
            out.add(new Kind.Component(name, finalKind, new Kind.Reader.Method(accessor.getSimpleName().toString()), null));
        }
        return invalid ? null : new Kind.RecordT(boundaryTypeName(elements, record), List.copyOf(out));
    }

    private Kind.Value classifyPojo(
            TypeElement pojo, String binaryName, PathContext ctx, Set<String> stack, Element anchor) {
        List<ExecutableElement> publicNonEmptyCtors = new ArrayList<>();
        for (Element enclosed : pojo.getEnclosedElements()) {
            if (enclosed.getKind() == ElementKind.CONSTRUCTOR
                    && enclosed instanceof ExecutableElement ctor
                    && ctor.getModifiers().contains(Modifier.PUBLIC)
                    && !ctor.getParameters().isEmpty()) {
                publicNonEmptyCtors.add(ctor);
            }
        }
        if (publicNonEmptyCtors.size() != 1) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": forbids type "
                            + binaryName
                            + ": need a java record or a single public all-args constructor");
            return null;
        }
        ExecutableElement ctor = publicNonEmptyCtors.get(0);
        if (!rejectCheckedThrowsOnCtor(ctor, binaryName, ctx, anchor)) {
            return null;
        }
        boolean isKotlinType = hasAnnotationNamed(pojo, KOTLIN_METADATA);
        List<Kind.Component> out = new ArrayList<>(ctor.getParameters().size());
        boolean invalid = false;
        for (VariableElement param : ctor.getParameters()) {
            String name = param.getSimpleName().toString();
            if (SYNTHETIC_ARG_NAME.matcher(name).matches()) {
                errors.error(
                        anchor,
                        "portal POJO "
                                + binaryName
                                + " lost constructor parameter names; compile with -parameters or use a record");
                invalid = true;
                continue;
            }
            PathContext fieldCtx = ctx.field(name);
            VariableElement field = findDeclaredField(pojo, name);
            ExecutableElement getter = findPojoGetter(pojo, name, isKotlinType);
            if (hasNullableTypeArgument(param.asType())
                    || (field != null && hasNullableTypeArgument(field.asType()))
                    || (getter != null && hasNullableTypeArgument(getter.getReturnType()))) {
                errors.error(
                        anchor,
                        "portal boundary "
                                + fieldCtx.getPath()
                                + ": nullable generic type arguments in DTO components are not supported");
                invalid = true;
                continue;
            }
            boolean nullable =
                    hasNullableOnElementOrType(param)
                            || (field != null && hasNullableOnElementOrType(field))
                            || (getter != null
                                    && (hasNullableOnElementOrType(getter)
                                            || hasNullableTypeAnnotation(getter.getReturnType())));
            if (nullable && param.asType().getKind().isPrimitive()) {
                errors.error(
                        anchor,
                        "portal boundary " + fieldCtx.getPath() + ": primitive component cannot be nullable");
                invalid = true;
                continue;
            }
            Kind.Reader reader = resolvePojoReader(pojo, binaryName, name, param.asType(), isKotlinType, fieldCtx, anchor);
            if (reader == null) {
                invalid = true;
                continue;
            }
            Kind.Value baseKind = classifyValue(param.asType(), fieldCtx, stack, anchor);
            if (baseKind == null) {
                invalid = true;
                continue;
            }
            Kind.Value finalKind = nullable ? new Kind.NullableT(baseKind) : baseKind;
            out.add(new Kind.Component(name, finalKind, reader, null));
        }
        return invalid ? null : new Kind.RecordT(boundaryTypeName(elements, pojo), List.copyOf(out));
    }

    private boolean rejectCheckedThrowsOnCtor(
            ExecutableElement ctor, String binaryName, PathContext ctx, Element anchor) {
        for (TypeMirror thrown : ctor.getThrownTypes()) {
            if (isCheckedException(thrown)) {
                errors.error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": DTO constructor on "
                                + binaryName
                                + " must not declare checked exception "
                                + thrown);
                return false;
            }
        }
        return true;
    }

    public boolean isCheckedException(TypeMirror thrown) {
        if (runtimeExceptionType != null && types.isAssignable(thrown, runtimeExceptionType)) {
            return false;
        }
        if (errorType != null && types.isAssignable(thrown, errorType)) {
            return false;
        }
        return true;
    }

    private ExecutableElement findRecordCanonicalConstructor(
            TypeElement record, List<? extends RecordComponentElement> components) {
        for (Element enclosed : record.getEnclosedElements()) {
            if (enclosed.getKind() != ElementKind.CONSTRUCTOR || !(enclosed instanceof ExecutableElement ctor)) {
                continue;
            }
            List<? extends VariableElement> params = ctor.getParameters();
            if (params.size() != components.size()) {
                continue;
            }
            boolean match = true;
            for (int i = 0; i < params.size(); i++) {
                if (!types.isSameType(types.erasure(params.get(i).asType()), types.erasure(components.get(i).asType()))) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return ctor;
            }
        }
        return null;
    }

    private Kind.Reader resolvePojoReader(
            TypeElement pojo,
            String binaryName,
            String name,
            TypeMirror expectedType,
            boolean isKotlinType,
            PathContext fieldCtx,
            Element anchor) {
        if (isKotlinType) {
            VariableElement backing = findDeclaredField(pojo, name);
            if (backing == null
                    || backing.getModifiers().contains(Modifier.STATIC)
                    || !sameBoundaryType(backing.asType(), expectedType)) {
                errors.error(
                        anchor,
                        "portal boundary "
                                + fieldCtx.getPath()
                                + ": portal Kotlin component "
                                + binaryName
                                + "."
                                + name
                                + " must be a constructor-backed property");
                return null;
            }
            String kotlinGetter = BoundaryTypes.INSTANCE.kotlinGetterName(name);
            ExecutableElement getter = findPublicZeroArgMethod(pojo, kotlinGetter);
            if (getter != null && sameBoundaryType(getter.getReturnType(), expectedType)) {
                return new Kind.Reader.Method(getter.getSimpleName().toString());
            }
        }
        String suffix = BoundaryTypes.INSTANCE.capitalizeAscii(name);
        List<String> candidates =
                isBooleanType(expectedType)
                        ? List.of(name, "get" + suffix, "is" + suffix)
                        : List.of(name, "get" + suffix);
        boolean foundWrongType = false;
        for (String candidate : candidates) {
            ExecutableElement method = findPublicZeroArgMethod(pojo, candidate);
            if (method != null) {
                if (sameBoundaryType(method.getReturnType(), expectedType)) {
                    return new Kind.Reader.Method(method.getSimpleName().toString());
                }
                foundWrongType = true;
            }
        }
        for (Element member : elements.getAllMembers(pojo)) {
            if (member.getKind() == ElementKind.FIELD
                    && member instanceof VariableElement field
                    && field.getSimpleName().contentEquals(name)
                    && field.getModifiers().contains(Modifier.PUBLIC)
                    && !field.getModifiers().contains(Modifier.STATIC)) {
                if (sameBoundaryType(field.asType(), expectedType)) {
                    return new Kind.Reader.Field(name);
                }
                foundWrongType = true;
            }
        }
        if (foundWrongType) {
            errors.error(
                    anchor,
                    "portal POJO "
                            + binaryName
                            + " component "
                            + name
                            + " needs a type-compatible reader for "
                            + expectedType);
        } else {
            errors.error(
                    anchor,
                    "portal POJO "
                            + binaryName
                            + " component "
                            + name
                            + " needs a public readable accessor ("
                            + name
                            + "(), get"
                            + suffix
                            + "(), or public field)");
        }
        return null;
    }

    private ExecutableElement findPojoGetter(TypeElement pojo, String name, boolean isKotlinType) {
        if (isKotlinType) {
            return findPublicZeroArgMethod(pojo, BoundaryTypes.INSTANCE.kotlinGetterName(name));
        }
        String suffix = BoundaryTypes.INSTANCE.capitalizeAscii(name);
        for (String candidate : List.of(name, "get" + suffix, "is" + suffix)) {
            ExecutableElement method = findPublicZeroArgMethod(pojo, candidate);
            if (method != null) {
                return method;
            }
        }
        return null;
    }

    private ExecutableElement findPublicZeroArgMethod(TypeElement owner, String methodName) {
        for (Element member : elements.getAllMembers(owner)) {
            if (member.getKind() == ElementKind.METHOD
                    && member instanceof ExecutableElement method
                    && method.getSimpleName().contentEquals(methodName)
                    && method.getParameters().isEmpty()
                    && method.getModifiers().contains(Modifier.PUBLIC)
                    && !method.getModifiers().contains(Modifier.STATIC)) {
                return method;
            }
        }
        return null;
    }

    private VariableElement findDeclaredField(TypeElement owner, String name) {
        for (Element enclosed : owner.getEnclosedElements()) {
            if (enclosed.getKind() == ElementKind.FIELD
                    && enclosed instanceof VariableElement field
                    && field.getSimpleName().contentEquals(name)) {
                return field;
            }
        }
        return null;
    }

    private boolean sameBoundaryType(TypeMirror actual, TypeMirror expected) {
        TypeMirror a = boxIfPrimitive(unwrapCovariantWildcard(actual));
        TypeMirror e = boxIfPrimitive(unwrapCovariantWildcard(expected));
        if (a == null || e == null) {
            return false;
        }
        if (a instanceof DeclaredType da && e instanceof DeclaredType de) {
            if (!types.isSameType(types.erasure(da), types.erasure(de))) {
                return false;
            }
            List<? extends TypeMirror> argsA = da.getTypeArguments();
            List<? extends TypeMirror> argsE = de.getTypeArguments();
            if (argsA.size() != argsE.size()) {
                return false;
            }
            for (int i = 0; i < argsA.size(); i++) {
                if (!sameBoundaryType(argsA.get(i), argsE.get(i))) {
                    return false;
                }
            }
            return true;
        }
        return types.isSameType(a, e);
    }

    private TypeMirror boxIfPrimitive(TypeMirror type) {
        if (type == null) {
            return null;
        }
        if (type.getKind().isPrimitive()) {
            return types.boxedClass((javax.lang.model.type.PrimitiveType) type).asType();
        }
        return type;
    }

    private boolean isBooleanType(TypeMirror type) {
        return type.getKind() == TypeKind.BOOLEAN || isExactType(type, "java.lang.Boolean");
    }

    private TypeMirror unwrapCovariantWildcard(TypeMirror mirror) {
        if (mirror instanceof WildcardType wt) {
            return (wt.getSuperBound() == null && wt.getExtendsBound() != null)
                    ? wt.getExtendsBound()
                    : null;
        }
        return mirror;
    }

    public boolean validateVisibility(TypeElement te, PathContext ctx, Element anchor) {
        String binaryName = elements.getBinaryName(te).toString();
        if (!te.getModifiers().contains(Modifier.PUBLIC)) {
            errors.error(anchor, "portal boundary " + ctx.getPath() + ": type " + binaryName + " must be public");
            return false;
        }
        NestingKind nesting = te.getNestingKind();
        if (nesting == NestingKind.ANONYMOUS || nesting == NestingKind.LOCAL) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": type "
                            + binaryName
                            + " must be a top-level or static nested class");
            return false;
        }
        if (nesting == NestingKind.MEMBER
                && te.getKind() == ElementKind.CLASS
                && !te.getModifiers().contains(Modifier.STATIC)) {
            errors.error(
                    anchor,
                    "portal boundary " + ctx.getPath() + ": member type " + binaryName + " must be static");
            return false;
        }
        Element enclosing = te.getEnclosingElement();
        while (enclosing instanceof TypeElement outer) {
            if (!outer.getModifiers().contains(Modifier.PUBLIC)) {
                errors.error(
                        anchor,
                        "portal boundary "
                                + ctx.getPath()
                                + ": type "
                                + binaryName
                                + " enclosing class "
                                + elements.getBinaryName(outer)
                                + " must be public");
                return false;
            }
            enclosing = outer.getEnclosingElement();
        }
        return true;
    }

    private boolean isEmptyObject(TypeElement te) {
        if (te.getKind() != ElementKind.CLASS
                || !te.getModifiers().contains(Modifier.PUBLIC)
                || !te.getModifiers().contains(Modifier.FINAL)) {
            return false;
        }
        boolean hasInstance = false;
        for (Element enclosed : te.getEnclosedElements()) {
            if (enclosed.getKind() == ElementKind.FIELD) {
                Set<Modifier> mods = enclosed.getModifiers();
                if (!mods.contains(Modifier.STATIC)) {
                    return false;
                }
                if (enclosed.getSimpleName().contentEquals("INSTANCE")
                        && mods.contains(Modifier.PUBLIC)
                        && mods.contains(Modifier.FINAL)
                        && enclosed.asType() instanceof DeclaredType ft
                        && ft.asElement().equals(te)) {
                    hasInstance = true;
                }
            }
        }
        return hasInstance;
    }

    public boolean hasNullableOnElementOrType(Element element) {
        return hasNullableAnnotation(element.getAnnotationMirrors())
                || hasNullableTypeAnnotation(element.asType());
    }

    public boolean hasNullableTypeAnnotation(TypeMirror mirror) {
        return mirror != null && hasNullableAnnotation(mirror.getAnnotationMirrors());
    }

    public boolean hasNullableAnnotation(List<? extends AnnotationMirror> mirrors) {
        for (AnnotationMirror mirror : mirrors) {
            if (mirror.getAnnotationType().asElement() instanceof TypeElement te
                    && BoundaryTypes.NULLABLE_ANNOTATION_NAMES.contains(te.getQualifiedName().toString())) {
                return true;
            }
        }
        return false;
    }

    public boolean hasNullableTypeArgument(TypeMirror mirror) {
        if (mirror instanceof DeclaredType dt) {
            for (TypeMirror arg : dt.getTypeArguments()) {
                if (hasNullableTypeAnnotation(arg) || hasNullableTypeArgument(arg)) {
                    return true;
                }
            }
        } else if (mirror instanceof ArrayType at) {
            TypeMirror comp = at.getComponentType();
            return hasNullableTypeAnnotation(comp) || hasNullableTypeArgument(comp);
        } else if (mirror instanceof WildcardType wt) {
            TypeMirror ext = wt.getExtendsBound();
            TypeMirror sup = wt.getSuperBound();
            return (ext != null && (hasNullableTypeAnnotation(ext) || hasNullableTypeArgument(ext)))
                    || (sup != null && (hasNullableTypeAnnotation(sup) || hasNullableTypeArgument(sup)));
        }
        return false;
    }

    public static boolean hasAnnotationNamed(Element element, String qualifiedName) {
        for (AnnotationMirror mirror : element.getAnnotationMirrors()) {
            if (mirror.getAnnotationType().asElement() instanceof TypeElement te
                    && te.getQualifiedName().contentEquals(qualifiedName)) {
                return true;
            }
        }
        return false;
    }

    public static BoundaryTypeName boundaryTypeName(Elements elements, TypeElement te) {
        PackageElement pkg = elements.getPackageOf(te);
        String pkgName = pkg.isUnnamed() ? "" : pkg.getQualifiedName().toString();
        ArrayDeque<String> names = new ArrayDeque<>();
        Element current = te;
        while (current instanceof TypeElement currentType) {
            names.addFirst(currentType.getSimpleName().toString());
            current = currentType.getEnclosingElement();
        }
        return new BoundaryTypeName(pkgName, List.copyOf(names));
    }

    public String jvmDescriptor(TypeMirror erasedMirror) {
        TypeKind kind = erasedMirror.getKind();
        return switch (kind) {
            case BOOLEAN -> "Z";
            case BYTE -> "B";
            case SHORT -> "S";
            case INT -> "I";
            case LONG -> "J";
            case FLOAT -> "F";
            case DOUBLE -> "D";
            case CHAR -> "C";
            case VOID -> "V";
            case ARRAY -> "[" + jvmDescriptor(((ArrayType) erasedMirror).getComponentType());
            case DECLARED -> {
                DeclaredType dt = (DeclaredType) erasedMirror;
                String binary = elements.getBinaryName((TypeElement) dt.asElement()).toString();
                yield "L" + binary.replace('.', '/') + ";";
            }
            default -> erasedMirror.toString();
        };
    }

    public String jvmBinaryName(TypeMirror erasedMirror) {
        TypeKind kind = erasedMirror.getKind();
        return switch (kind) {
            case BOOLEAN -> "boolean";
            case BYTE -> "byte";
            case SHORT -> "short";
            case INT -> "int";
            case LONG -> "long";
            case FLOAT -> "float";
            case DOUBLE -> "double";
            case CHAR -> "char";
            case VOID -> "void";
            case ARRAY -> "[" + arrayComponentJvmName(((ArrayType) erasedMirror).getComponentType());
            case DECLARED -> {
                DeclaredType dt = (DeclaredType) erasedMirror;
                yield elements.getBinaryName((TypeElement) dt.asElement()).toString();
            }
            default -> erasedMirror.toString();
        };
    }

    private String arrayComponentJvmName(TypeMirror component) {
        return switch (component.getKind()) {
            case BOOLEAN -> "Z";
            case BYTE -> "B";
            case SHORT -> "S";
            case INT -> "I";
            case LONG -> "J";
            case FLOAT -> "F";
            case DOUBLE -> "D";
            case CHAR -> "C";
            case ARRAY -> "[" + arrayComponentJvmName(((ArrayType) component).getComponentType());
            case DECLARED ->
                    "L"
                            + elements.getBinaryName((TypeElement) ((DeclaredType) component).asElement())
                            + ";";
            default -> component.toString();
        };
    }

    private String declaredBinaryName(TypeMirror type) {
        if (type instanceof DeclaredType dt && dt.asElement() instanceof TypeElement te) {
            return elements.getBinaryName(te).toString();
        }
        return null;
    }

    private boolean isExactType(TypeMirror type, String qualifiedName) {
        return type instanceof DeclaredType dt
                && dt.asElement() instanceof TypeElement te
                && te.getQualifiedName().contentEquals(qualifiedName);
    }

    private static Kind.Value primitiveKind(TypeKind kind) {
        return switch (kind) {
            case BOOLEAN -> Kind.BooleanT.INSTANCE;
            case BYTE -> Kind.ByteT.INSTANCE;
            case SHORT -> Kind.ShortT.INSTANCE;
            case INT -> Kind.IntT.INSTANCE;
            case LONG -> Kind.LongT.INSTANCE;
            case FLOAT -> Kind.FloatT.INSTANCE;
            case DOUBLE -> Kind.DoubleT.INSTANCE;
            case CHAR -> Kind.CharT.INSTANCE;
            default -> throw new IllegalArgumentException("Unexpected primitive kind: " + kind);
        };
    }
}
