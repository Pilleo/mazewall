// @ref: docs/architecture/portals.md
package dev.mazewall.portal.processor;

import dev.mazewall.portal.processor.internal.JavaModelBoundaryClassifier;
import dev.mazewall.portal.processor.internal.JavaModelBoundaryClassifier.ErrorSink;
import dev.mazewall.portal.spi.schema.BoundaryTypes;
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind;
import dev.mazewall.portal.spi.schema.BoundaryTypes.PathContext;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.TypeElement;
import javax.lang.model.element.VariableElement;
import javax.lang.model.type.DeclaredType;
import javax.lang.model.type.ExecutableType;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.util.Elements;
import javax.lang.model.util.Types;

/**
 * Compile-time JSR-269 validator for {@code @PortalCallback} interfaces with exact parity against
 * {@code BoundaryCallbackDescriptor} and {@code RuntimeSchemaCompiler}.
 */
final class PortalCallbackValidator implements JavaModelBoundaryClassifier.CallbackClassifier {
    static final int MAX_CALLBACK_METHODS = 64;
    private static final String GRANT_FROM = "dev.mazewall.portal.PortalGrantFrom";
    private static final String INPUT_SNAPSHOT_ADAPTER = "dev.mazewall.portal.PortalInputSnapshotAdapter";
    private static final String KOTLIN_CONTINUATION = "kotlin.coroutines.Continuation";

    private final Elements elements;
    private final Types types;
    private final TypeMirror autoCloseableType;
    private final TypeMirror exceptionType;
    private final TypeMirror errorType;
    private final Set<String> validatedCallbacks;

    PortalCallbackValidator(Elements elements, Types types, Set<String> validatedCallbacks) {
        this.elements = elements;
        this.types = types;
        TypeElement ac = elements.getTypeElement("java.lang.AutoCloseable");
        this.autoCloseableType = ac != null ? ac.asType() : null;
        TypeElement ex = elements.getTypeElement("java.lang.Exception");
        this.exceptionType = ex != null ? ex.asType() : null;
        TypeElement err = elements.getTypeElement("java.lang.Error");
        this.errorType = err != null ? err.asType() : null;
        this.validatedCallbacks = validatedCallbacks;
    }

    @Override
    public Kind.CallbackT classify(
            TypeElement callbackInterface,
            PathContext ctx,
            JavaModelBoundaryClassifier classifier,
            Element anchor) {
        validatedCallbacks.add(elements.getBinaryName(callbackInterface).toString());
        return validate(callbackInterface, ctx, classifier, anchor);
    }

    void validateStandalone(TypeElement callbackInterface, ErrorSink errorSink) {
        String binaryName = elements.getBinaryName(callbackInterface).toString();
        if (!validatedCallbacks.add(binaryName)) {
            return;
        }
        JavaModelBoundaryClassifier classifier = new JavaModelBoundaryClassifier(elements, types, errorSink);
        PathContext ctx = PathContext.Companion.unspecified(binaryName);
        var _ = validate(callbackInterface, ctx, classifier, callbackInterface);
    }

    private Kind.CallbackT validate(
            TypeElement callbackInterface,
            PathContext ctx,
            JavaModelBoundaryClassifier classifier,
            Element anchor) {
        ErrorSink errors = classifier.errorSink();
        String binaryName = elements.getBinaryName(callbackInterface).toString();
        if (!validateCallbackHeader(callbackInterface, binaryName, ctx, classifier, errors, anchor)) {
            return null;
        }
        List<ExecutableElement> methods = resolveAbstractMethods(callbackInterface, binaryName, ctx, classifier, errors, anchor);
        if (methods == null) {
            return null;
        }
        if (methods.isEmpty() || methods.size() > MAX_CALLBACK_METHODS) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": @PortalCallback interface "
                            + binaryName
                            + " must declare 1.."
                            + MAX_CALLBACK_METHODS
                            + " abstract methods, found "
                            + methods.size());
            return null;
        }
        List<Kind.CallbackMethod> compiled = new ArrayList<>(methods.size());
        boolean failed = false;
        for (int i = 0; i < methods.size(); i++) {
            Kind.CallbackMethod method =
                    describeMethod(callbackInterface, binaryName, methods.get(i), i, ctx, classifier, errors, anchor);
            if (method == null) {
                failed = true;
            } else {
                compiled.add(method);
            }
        }
        if (failed) {
            return null;
        }
        return new Kind.CallbackT(
                JavaModelBoundaryClassifier.boundaryTypeName(elements, callbackInterface),
                List.copyOf(compiled));
    }

    private boolean validateCallbackHeader(
            TypeElement type,
            String binaryName,
            PathContext ctx,
            JavaModelBoundaryClassifier classifier,
            ErrorSink errors,
            Element anchor) {
        if (type.getKind() != ElementKind.INTERFACE) {
            errors.error(
                    anchor,
                    "portal boundary " + ctx.getPath() + ": @PortalCallback type " + binaryName + " must be an interface");
            return false;
        }
        if (!classifier.validateVisibility(type, ctx, anchor)) {
            return false;
        }
        if (!type.getTypeParameters().isEmpty()) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": generic @PortalCallback interface "
                            + binaryName
                            + " is not supported");
            return false;
        }
        if (type.getModifiers().contains(Modifier.SEALED)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": sealed @PortalCallback interface "
                            + binaryName
                            + " is not supported");
            return false;
        }
        if (JavaModelBoundaryClassifier.hasAnnotationNamed(type, JavaModelBoundaryClassifier.PORTAL_HANDLE)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": @PortalCallback interface "
                            + binaryName
                            + " cannot also be annotated with @PortalHandle");
            return false;
        }
        if (autoCloseableType != null && types.isAssignable(types.erasure(type.asType()), autoCloseableType)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": @PortalCallback interface "
                            + binaryName
                            + " cannot extend AutoCloseable");
            return false;
        }
        return true;
    }

    private List<ExecutableElement> resolveAbstractMethods(
            TypeElement cbInterface,
            String binaryName,
            PathContext ctx,
            JavaModelBoundaryClassifier classifier,
            ErrorSink errors,
            Element anchor) {
        List<ExecutableElement> collected = new ArrayList<>();
        collectInterfaceMethods(cbInterface, new HashSet<>(), collected);
        List<ExecutableElement> nonOverridden = new ArrayList<>(collected.size());
        for (ExecutableElement candidate : collected) {
            boolean overridden = false;
            for (ExecutableElement other : collected) {
                if (!other.equals(candidate) && elements.overrides(other, candidate, cbInterface)) {
                    overridden = true;
                    break;
                }
            }
            if (!overridden && candidate.getModifiers().contains(Modifier.ABSTRACT)) {
                nonOverridden.add(candidate);
            }
        }
        Map<String, List<ExecutableElement>> bySig = new LinkedHashMap<>();
        for (ExecutableElement method : nonOverridden) {
            String sig = erasedParamSig(method, classifier);
            bySig.computeIfAbsent(sig, unused -> new ArrayList<>()).add(method);
        }
        List<ExecutableElement> winners = new ArrayList<>(bySig.size());
        for (Map.Entry<String, List<ExecutableElement>> entry : bySig.entrySet()) {
            ExecutableElement winner = resolveOverride(cbInterface, binaryName, entry.getKey(), entry.getValue(), ctx, errors, anchor);
            if (winner == null) {
                return null;
            }
            winners.add(winner);
        }
        winners.sort(Comparator.comparing(m -> jvmSignature(m, classifier)));
        return winners;
    }

    private void collectInterfaceMethods(
            TypeElement iface, Set<String> visited, List<ExecutableElement> out) {
        String key = elements.getBinaryName(iface).toString();
        if (!visited.add(key)) {
            return;
        }
        for (Element enclosed : iface.getEnclosedElements()) {
            if (enclosed.getKind() != ElementKind.METHOD || !(enclosed instanceof ExecutableElement method)) {
                continue;
            }
            Set<Modifier> mods = method.getModifiers();
            if (mods.contains(Modifier.STATIC)
                    || mods.contains(Modifier.PRIVATE)
                    || !mods.contains(Modifier.PUBLIC)) {
                continue;
            }
            if (method.getEnclosingElement() instanceof TypeElement owner
                    && owner.getQualifiedName().contentEquals("java.lang.Object")) {
                continue;
            }
            out.add(method);
        }
        for (TypeMirror superMirror : iface.getInterfaces()) {
            if (superMirror instanceof DeclaredType dt && dt.asElement() instanceof TypeElement superIface) {
                collectInterfaceMethods(superIface, visited, out);
            }
        }
    }

    private ExecutableElement resolveOverride(
            TypeElement owner,
            String binaryName,
            String sig,
            List<ExecutableElement> candidates,
            PathContext ctx,
            ErrorSink errors,
            Element anchor) {
        if (candidates.size() == 1) {
            return candidates.get(0);
        }
        for (ExecutableElement candidate : candidates) {
            if (candidate.getEnclosingElement().equals(owner)) {
                return candidate;
            }
        }
        List<ExecutableElement> mostSpecific = new ArrayList<>();
        for (ExecutableElement candidate : candidates) {
            TypeMirror candOwner = types.erasure(candidate.getEnclosingElement().asType());
            boolean dominates = true;
            for (ExecutableElement other : candidates) {
                if (!candidate.equals(other)
                        && !types.isAssignable(candOwner, types.erasure(other.getEnclosingElement().asType()))) {
                    dominates = false;
                    break;
                }
            }
            if (dominates) {
                mostSpecific.add(candidate);
            }
        }
        if (mostSpecific.size() == 1) {
            return mostSpecific.get(0);
        }
        TypeMirror firstRet = types.erasure(candidates.get(0).getReturnType());
        boolean sameRet =
                candidates.stream().allMatch(c -> types.isSameType(firstRet, types.erasure(c.getReturnType())));
        if (sameRet) {
            return candidates.stream()
                    .min(Comparator.comparing(m -> elements.getBinaryName((TypeElement) m.getEnclosingElement()).toString()))
                    .orElseThrow();
        }
        errors.error(
                anchor,
                "portal boundary "
                        + ctx.getPath()
                        + ": @PortalCallback interface "
                        + binaryName
                        + " inherits conflicting methods for "
                        + sig);
        return null;
    }

    private Kind.CallbackMethod describeMethod(
            TypeElement cbInterface,
            String binaryName,
            ExecutableElement method,
            int index,
            PathContext callbackCtx,
            JavaModelBoundaryClassifier classifier,
            ErrorSink errors,
            Element anchor) {
        String methodName = method.getSimpleName().toString();
        PathContext methodCtx = callbackCtx.field(methodName);
        if (!method.getTypeParameters().isEmpty()) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + methodCtx.getPath()
                            + ": generic @PortalCallback method "
                            + binaryName
                            + "."
                            + methodName
                            + " is not supported");
            return null;
        }
        List<? extends VariableElement> declaredParams = method.getParameters();
        if (!declaredParams.isEmpty()
                && KOTLIN_CONTINUATION.equals(
                        classifier.jvmBinaryName(types.erasure(declaredParams.get(declaredParams.size() - 1).asType())))
                && "java.lang.Object".equals(classifier.jvmBinaryName(types.erasure(method.getReturnType())))) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + methodCtx.getPath()
                            + ": suspend @PortalCallback method "
                            + binaryName
                            + "."
                            + methodName
                            + " is not supported");
            return null;
        }

        ExecutableType resolvedMember = (ExecutableType) types.asMemberOf((DeclaredType) cbInterface.asType(), method);
        List<? extends TypeMirror> resolvedParamTypes = resolvedMember.getParameterTypes();
        TypeMirror resolvedReturnType = resolvedMember.getReturnType();

        List<Kind.CallbackParameter> compiledParams = new ArrayList<>(declaredParams.size());
        boolean failed = false;
        for (int i = 0; i < declaredParams.size(); i++) {
            Kind.CallbackParameter compiledParam =
                    describeParam(
                            binaryName,
                            methodName,
                            declaredParams.get(i),
                            resolvedParamTypes.get(i),
                            methodCtx,
                            classifier,
                            errors,
                            anchor);
            if (compiledParam == null) {
                failed = true;
            } else {
                compiledParams.add(compiledParam);
            }
        }

        PathContext returnCtx = methodCtx.field("return");
        if (classifier.hasNullableTypeArgument(resolvedReturnType)
                || classifier.hasNullableTypeArgument(method.getReturnType())) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + returnCtx.getPath()
                            + ": nullable generic type arguments are not supported in @PortalCallback return types");
            return null;
        }
        Kind.Result replyKind;
        boolean replyNullable;
        if (resolvedReturnType.getKind() == TypeKind.VOID
                || (resolvedReturnType instanceof DeclaredType dt
                        && dt.asElement() instanceof TypeElement te
                        && te.getQualifiedName().contentEquals("java.lang.Void"))) {
            replyKind = Kind.UnitT.INSTANCE;
            replyNullable = false;
        } else {
            if (!rejectForbiddenEndpointType(resolvedReturnType, returnCtx, errors, anchor)) {
                return null;
            }
            replyKind = classifier.classifyValue(resolvedReturnType, returnCtx, new HashSet<>(), anchor);
            replyNullable =
                    classifier.hasNullableAnnotation(method.getAnnotationMirrors())
                            || classifier.hasNullableTypeAnnotation(method.getReturnType())
                            || classifier.hasNullableTypeAnnotation(resolvedReturnType);
            if (replyNullable && resolvedReturnType.getKind().isPrimitive()) {
                errors.error(
                        anchor,
                        "portal boundary "
                                + returnCtx.getPath()
                                + ": primitive return type on "
                                + binaryName
                                + "."
                                + methodName
                                + " cannot be nullable");
                return null;
            }
        }
        List<String> thrownNames = collectCallbackExceptions(binaryName, methodName, method, errors, anchor);
        if (failed || replyKind == null || thrownNames == null) {
            return null;
        }
        return new Kind.CallbackMethod(
                index,
                methodName,
                jvmSignature(method, classifier),
                List.copyOf(compiledParams),
                replyKind,
                replyNullable,
                thrownNames);
    }

    private Kind.CallbackParameter describeParam(
            String ownerBinaryName,
            String methodName,
            VariableElement param,
            TypeMirror resolvedType,
            PathContext methodCtx,
            JavaModelBoundaryClassifier classifier,
            ErrorSink errors,
            Element anchor) {
        String paramName = param.getSimpleName().toString();
        PathContext paramCtx = methodCtx.field(paramName);
        if (JavaModelBoundaryClassifier.hasAnnotationNamed(param, GRANT_FROM)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + paramCtx.getPath()
                            + ": @PortalGrantFrom is not supported on @PortalCallback parameters");
            return null;
        }
        if (JavaModelBoundaryClassifier.hasAnnotationNamed(param, INPUT_SNAPSHOT_ADAPTER)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + paramCtx.getPath()
                            + ": @PortalInputSnapshotAdapter is not supported on @PortalCallback parameters");
            return null;
        }
        if (classifier.hasNullableTypeArgument(resolvedType) || classifier.hasNullableTypeArgument(param.asType())) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + paramCtx.getPath()
                            + ": nullable generic type arguments are not supported in @PortalCallback parameters");
            return null;
        }
        if (!rejectForbiddenEndpointType(resolvedType, paramCtx, errors, anchor)) {
            return null;
        }
        Kind.Value kind = classifier.classifyValue(resolvedType, paramCtx, new HashSet<>(), anchor);
        if (kind == null) {
            return null;
        }
        boolean nullable =
                classifier.hasNullableOnElementOrType(param)
                        || classifier.hasNullableTypeAnnotation(resolvedType);
        if (nullable && resolvedType.getKind().isPrimitive()) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + paramCtx.getPath()
                            + ": primitive parameter on "
                            + ownerBinaryName
                            + "."
                            + methodName
                            + " cannot be nullable");
            return null;
        }
        return new Kind.CallbackParameter(paramName, kind, nullable);
    }

    private boolean rejectForbiddenEndpointType(
            TypeMirror mirror, PathContext ctx, ErrorSink errors, Element anchor) {
        if (!(mirror instanceof DeclaredType dt) || !(dt.asElement() instanceof TypeElement te)) {
            return true;
        }
        String binaryName = elements.getBinaryName(te).toString();
        if (JavaModelBoundaryClassifier.hasAnnotationNamed(te, JavaModelBoundaryClassifier.PORTAL_CALLBACK)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": nested @PortalCallback type "
                            + binaryName
                            + " is not supported");
            return false;
        }
        if (JavaModelBoundaryClassifier.hasAnnotationNamed(te, JavaModelBoundaryClassifier.PORTAL_HANDLE)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": @PortalHandle type "
                            + binaryName
                            + " is not supported inside @PortalCallback");
            return false;
        }
        if (BoundaryTypes.READ_FD.equals(binaryName)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": Capability.ReadFd is not supported inside @PortalCallback");
            return false;
        }
        if (BoundaryTypes.PORTAL_BLOB.equals(binaryName)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": PortalBlob is not supported inside @PortalCallback");
            return false;
        }
        return true;
    }

    private List<String> collectCallbackExceptions(
            String binaryName,
            String methodName,
            ExecutableElement method,
            ErrorSink errors,
            Element anchor) {
        List<String> names = new ArrayList<>();
        for (TypeMirror tm : method.getThrownTypes()) {
            TypeMirror erased = types.erasure(tm);
            if (!(erased instanceof DeclaredType dt) || !(dt.asElement() instanceof TypeElement te)) {
                errors.error(
                        anchor,
                        "portal @PortalCallback method "
                                + binaryName
                                + "."
                                + methodName
                                + " declares unsupported thrown type: "
                                + tm);
                return null;
            }
            boolean isEx = exceptionType != null && types.isAssignable(te.asType(), exceptionType);
            boolean isErr = errorType != null && types.isAssignable(te.asType(), errorType);
            if (!isEx && !isErr) {
                errors.error(
                        anchor,
                        "portal @PortalCallback method "
                                + binaryName
                                + "."
                                + methodName
                                + " declares unsupported non-Exception checked Throwable: "
                                + elements.getBinaryName(te));
                return null;
            }
            names.add(elements.getBinaryName(te).toString());
        }
        return names.stream().distinct().sorted().toList();
    }

    private String erasedParamSig(ExecutableElement method, JavaModelBoundaryClassifier classifier) {
        StringBuilder sb = new StringBuilder();
        sb.append(method.getSimpleName()).append('(');
        List<? extends VariableElement> params = method.getParameters();
        for (int i = 0; i < params.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(classifier.jvmBinaryName(types.erasure(params.get(i).asType())));
        }
        sb.append(')');
        return sb.toString();
    }

    private String jvmSignature(ExecutableElement method, JavaModelBoundaryClassifier classifier) {
        StringBuilder sb = new StringBuilder();
        sb.append(method.getSimpleName()).append('(');
        for (VariableElement param : method.getParameters()) {
            sb.append(classifier.jvmDescriptor(types.erasure(param.asType())));
        }
        sb.append(')').append(classifier.jvmDescriptor(types.erasure(method.getReturnType())));
        return sb.toString();
    }
}
