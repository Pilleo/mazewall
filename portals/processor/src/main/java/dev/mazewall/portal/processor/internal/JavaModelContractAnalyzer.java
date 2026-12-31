// @ref: docs/architecture/portals.md
package dev.mazewall.portal.processor.internal;

import dev.mazewall.portal.PortalGrantRootId;
import dev.mazewall.portal.processor.internal.JavaModelBoundaryClassifier.ErrorSink;
import dev.mazewall.portal.processor.internal.NativeWorkerModel.NativeCatchSpec;
import dev.mazewall.portal.processor.internal.NativeWorkerModel.NativeMethodSpec;
import dev.mazewall.portal.processor.internal.NativeWorkerModel.NativeParamSpec;
import dev.mazewall.portal.spi.schema.BoundaryTypeName;
import dev.mazewall.portal.spi.schema.BoundaryTypes;
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind;
import dev.mazewall.portal.spi.schema.BoundaryTypes.PathContext;
import dev.mazewall.portal.spi.schema.PortalWireHandleDescriptor;
import dev.mazewall.portal.spi.schema.PortalWireMethodDescriptor;
import dev.mazewall.portal.spi.schema.PortalWireParameterDescriptor;
import dev.mazewall.portal.spi.schema.PortalWireReplyDescriptor;
import dev.mazewall.portal.spi.schema.PortalWireSchema;
import dev.mazewall.portal.wire.PortalCodec;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import javax.lang.model.element.AnnotationMirror;
import javax.lang.model.element.AnnotationValue;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.NestingKind;
import javax.lang.model.element.TypeElement;
import javax.lang.model.element.VariableElement;
import javax.lang.model.type.ArrayType;
import javax.lang.model.type.DeclaredType;
import javax.lang.model.type.ExecutableType;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.type.WildcardType;
import javax.lang.model.util.Elements;
import javax.lang.model.util.Types;

/**
 * Unified JSR-269 contract analyzer shared by {@code PortalContractProcessor} and
 * {@code PortalNativeEntrypointProcessor}.
 *
 * <p>Achieves byte-for-byte {@code methodId} and {@code SCHEMA_FINGERPRINT} parity with
 * {@code RuntimeSchemaCompiler}, including {@code default} interface methods, inherited generic
 * superinterfaces, all 8 {@link BoundaryTypes#NULLABLE_ANNOTATION_NAMES}, {@code @PortalGrantFrom},
 * and declared checked exception sorting.
 */
public final class JavaModelContractAnalyzer {
    private static final String INPUT_SNAPSHOT_ADAPTER = "dev.mazewall.portal.PortalInputSnapshotAdapter";
    private static final String GRANT_FROM = "dev.mazewall.portal.PortalGrantFrom";
    private static final String PORTAL_HANDLE = "dev.mazewall.portal.PortalHandle";
    private static final String PORTAL_CALLBACK = "dev.mazewall.portal.PortalCallback";
    private static final String KOTLIN_CONTINUATION = "kotlin.coroutines.Continuation";
    private static final String KOTLIN_UNIT = "kotlin.Unit";
    private static final int MAX_CALLBACK_SLOTS_PER_METHOD = 8;

    private final Elements elements;
    private final Types types;
    private final TypeMirror exceptionType;
    private final TypeMirror errorType;

    /** Extension hooks plugging {@code @PortalCallback} and {@code @PortalHandle} validation into contract analysis. */
    public interface ContractExtensions {
        JavaModelBoundaryClassifier.CallbackClassifier callbackClassifier();

        JavaModelBoundaryClassifier.HandleClassifier handleClassifier();

        List<PortalWireHandleDescriptor> compileHandles(
                TypeElement rootService,
                String rootServiceBinaryName,
                List<TypeElement> returnedHandles,
                Map<Integer, String> seenIds,
                JavaModelContractAnalyzer analyzer,
                JavaModelBoundaryClassifier classifier,
                ErrorSink errorSink);
    }

    public record AnalyzedContract(
            BoundaryTypeName contractTypeName,
            String schemaFingerprint,
            List<NativeMethodSpec> methods) {}

    public JavaModelContractAnalyzer(Elements elements, Types types) {
        this.elements = elements;
        this.types = types;
        TypeElement ex = elements.getTypeElement("java.lang.Exception");
        this.exceptionType = ex != null ? ex.asType() : null;
        TypeElement err = elements.getTypeElement("java.lang.Error");
        this.errorType = err != null ? err.asType() : null;
    }

    public AnalyzedContract analyze(
            TypeElement contract, boolean rejectHandlesAndCallbacks, ErrorSink errorSink) {
        return analyze(contract, rejectHandlesAndCallbacks, null, errorSink);
    }

    public AnalyzedContract analyze(
            TypeElement contract,
            boolean rejectHandlesAndCallbacks,
            ContractExtensions extensions,
            ErrorSink errorSink) {
        TrackingErrorSink sink = new TrackingErrorSink(errorSink);
        JavaModelBoundaryClassifier classifier =
                rejectHandlesAndCallbacks || extensions == null
                        ? new JavaModelBoundaryClassifier(elements, types, sink)
                        : new JavaModelBoundaryClassifier(
                                elements,
                                types,
                                sink,
                                extensions.callbackClassifier(),
                                extensions.handleClassifier());
        if (!validateContractHeader(contract, rejectHandlesAndCallbacks, sink)) {
            return null;
        }
        String serviceBinaryName = elements.getBinaryName(contract).toString();
        List<ExecutableElement> effectiveMethods =
                resolveEffectiveMethods(contract, serviceBinaryName, false, classifier, sink);
        if (sink.hasErrors()) {
            return null;
        }
        if (effectiveMethods.isEmpty()) {
            sink.error(contract, "portal service " + serviceBinaryName + " has no callable methods");
            return null;
        }
        List<String> methodNames = effectiveMethods.stream().map(m -> m.getSimpleName().toString()).toList();
        List<String> constantNames = NativeWorkerModel.computeMethodConstantNames(methodNames);
        Map<Integer, String> seenIds = new HashMap<>();
        List<NativeMethodSpec> nativeMethods = new ArrayList<>(effectiveMethods.size());
        List<PortalWireMethodDescriptor> wireMethods = new ArrayList<>(effectiveMethods.size());
        List<TypeElement> returnedHandles = new ArrayList<>();
        DeclaredType contractType = (DeclaredType) contract.asType();

        for (int i = 0; i < effectiveMethods.size(); i++) {
            ExecutableElement method = effectiveMethods.get(i);
            CompiledMethod compiled =
                    compileMethod(
                            contract,
                            contractType,
                            serviceBinaryName,
                            serviceBinaryName,
                            method,
                            constantNames.get(i),
                            seenIds,
                            rejectHandlesAndCallbacks,
                            !rejectHandlesAndCallbacks && extensions != null,
                            !rejectHandlesAndCallbacks && extensions != null,
                            false,
                            classifier,
                            sink);
            if (compiled != null) {
                nativeMethods.add(compiled.nativeSpec());
                wireMethods.add(compiled.wireDescriptor());
                if (compiled.returnedHandle() != null) {
                    returnedHandles.add(compiled.returnedHandle());
                }
            }
        }
        List<PortalWireHandleDescriptor> wireHandles = List.of();
        if (!rejectHandlesAndCallbacks && extensions != null && !returnedHandles.isEmpty()) {
            wireHandles =
                    extensions.compileHandles(
                            contract,
                            serviceBinaryName,
                            returnedHandles,
                            seenIds,
                            this,
                            classifier,
                            sink);
        }
        if (sink.hasErrors()) {
            return null;
        }
        String fingerprint =
                PortalWireSchema.fingerprint(serviceBinaryName, wireMethods, List.of(), wireHandles);
        return new AnalyzedContract(
                JavaModelBoundaryClassifier.boundaryTypeName(elements, contract),
                fingerprint,
                List.copyOf(nativeMethods));
    }

    public PortalWireMethodDescriptor compileHandleMethod(
            String rootServiceBinaryName,
            TypeElement handleInterface,
            ExecutableElement method,
            Map<Integer, String> seenIds,
            JavaModelBoundaryClassifier classifier,
            ErrorSink errorSink) {
        TrackingErrorSink sink = new TrackingErrorSink(errorSink);
        String handleBinaryName = elements.getBinaryName(handleInterface).toString();
        CompiledMethod compiled =
                compileMethod(
                        handleInterface,
                        (DeclaredType) handleInterface.asType(),
                        rootServiceBinaryName,
                        handleBinaryName,
                        method,
                        method.getSimpleName().toString(),
                        seenIds,
                        false,
                        false,
                        false,
                        true,
                        classifier,
                        sink);
        return compiled != null && !sink.hasErrors() ? compiled.wireDescriptor() : null;
    }

    private boolean validateContractHeader(
            TypeElement contract, boolean rejectHandlesAndCallbacks, TrackingErrorSink sink) {
        if (contract.getKind() != ElementKind.INTERFACE
                || !contract.getModifiers().contains(Modifier.PUBLIC)) {
            sink.error(
                    contract,
                    "portal contract " + contract.getQualifiedName() + " must be a public interface");
            return false;
        }
        NestingKind nesting = contract.getNestingKind();
        if (nesting == NestingKind.ANONYMOUS || nesting == NestingKind.LOCAL) {
            sink.error(
                    contract,
                    "portal contract "
                            + contract.getQualifiedName()
                            + " must be a top-level or static nested interface");
            return false;
        }
        Element enclosing = contract.getEnclosingElement();
        while (enclosing instanceof TypeElement outer) {
            if (!outer.getModifiers().contains(Modifier.PUBLIC)) {
                sink.error(
                        contract,
                        "portal contract enclosing class " + elements.getBinaryName(outer) + " must be public");
                return false;
            }
            enclosing = outer.getEnclosingElement();
        }
        if (!contract.getTypeParameters().isEmpty()) {
            sink.error(
                    contract,
                    "portal contract " + contract.getQualifiedName() + " must not declare type parameters");
            return false;
        }
        if (JavaModelBoundaryClassifier.hasAnnotationNamed(contract, PORTAL_HANDLE)) {
            String prefix =
                    rejectHandlesAndCallbacks
                            ? "@PortalNativeEntrypoint does not support @PortalHandle contracts: "
                            : "portal root contract cannot be annotated with @PortalHandle: ";
            sink.error(contract, prefix + elements.getBinaryName(contract));
            return false;
        }
        if (JavaModelBoundaryClassifier.hasAnnotationNamed(contract, PORTAL_CALLBACK)) {
            String prefix =
                    rejectHandlesAndCallbacks
                            ? "@PortalNativeEntrypoint does not support @PortalCallback contracts: "
                            : "portal root contract cannot be annotated with @PortalCallback: ";
            sink.error(contract, prefix + elements.getBinaryName(contract));
            return false;
        }
        if (rejectHandlesAndCallbacks) {
            Set<String> visited = new HashSet<>();
            visited.add(elements.getBinaryName(contract).toString());
            for (TypeMirror superMirror : contract.getInterfaces()) {
                if (!checkNoHandleOrCallback(
                        superMirror,
                        elements.getBinaryName(contract).toString(),
                        "<superinterface>",
                        "extends",
                        contract,
                        visited,
                        sink)) {
                    return false;
                }
            }
        }
        return true;
    }

    public List<ExecutableElement> resolveEffectiveMethods(
            TypeElement contract,
            String serviceBinaryName,
            boolean excludeZeroArgClose,
            JavaModelBoundaryClassifier classifier,
            ErrorSink errorSink) {
        TrackingErrorSink sink =
                errorSink instanceof TrackingErrorSink existing ? existing : new TrackingErrorSink(errorSink);
        List<ExecutableElement> collected = new ArrayList<>();
        Set<String> visitedInterfaces = new HashSet<>();
        collectInterfaceMethods(contract, visitedInterfaces, excludeZeroArgClose, collected);

        // Eliminate any method overridden by a more specific method in the contract hierarchy
        // (matching javac's synthetic bridge elimination in RuntimeSchemaCompiler).
        List<ExecutableElement> nonOverridden = new ArrayList<>(collected.size());
        for (ExecutableElement candidate : collected) {
            boolean overridden = false;
            for (ExecutableElement other : collected) {
                if (!other.equals(candidate) && elements.overrides(other, candidate, contract)) {
                    overridden = true;
                    break;
                }
            }
            if (!overridden) {
                nonOverridden.add(candidate);
            }
        }

        Map<String, List<ExecutableElement>> bySignature = new LinkedHashMap<>();
        for (ExecutableElement method : nonOverridden) {
            String sig = erasedSignature(method, classifier);
            bySignature.computeIfAbsent(sig, unused -> new ArrayList<>()).add(method);
        }

        List<Map.Entry<String, ExecutableElement>> winners = new ArrayList<>(bySignature.size());
        for (Map.Entry<String, List<ExecutableElement>> entry : bySignature.entrySet()) {
            String sig = entry.getKey();
            List<ExecutableElement> candidates = entry.getValue();
            if (!checkGrantRootsConsistent(candidates, serviceBinaryName, sig, sink)) {
                continue;
            }
            ExecutableElement winner = resolveOverride(contract, serviceBinaryName, sig, candidates, sink);
            if (winner != null) {
                winners.add(Map.entry(sig, winner));
            }
        }
        winners.sort(Map.Entry.comparingByKey());
        return winners.stream().map(Map.Entry::getValue).toList();
    }

    private void collectInterfaceMethods(
            TypeElement iface,
            Set<String> visited,
            boolean excludeZeroArgClose,
            List<ExecutableElement> out) {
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
            if (excludeZeroArgClose
                    && method.getSimpleName().contentEquals("close")
                    && method.getParameters().isEmpty()) {
                continue;
            }
            out.add(method);
        }
        for (TypeMirror superMirror : iface.getInterfaces()) {
            if (superMirror instanceof DeclaredType dt && dt.asElement() instanceof TypeElement superIface) {
                collectInterfaceMethods(superIface, visited, excludeZeroArgClose, out);
            }
        }
    }

    private boolean checkGrantRootsConsistent(
            List<ExecutableElement> candidates,
            String serviceBinaryName,
            String sig,
            TrackingErrorSink sink) {
        if (candidates.size() <= 1) {
            return true;
        }
        List<String> expected = grantRootsOf(candidates.get(0));
        for (int i = 1; i < candidates.size(); i++) {
            if (!expected.equals(grantRootsOf(candidates.get(i)))) {
                sink.error(candidates.get(0), "portal grant roots conflict on " + serviceBinaryName + "." + sig);
                return false;
            }
        }
        return true;
    }

    private List<String> grantRootsOf(ExecutableElement method) {
        List<String> roots = new ArrayList<>(method.getParameters().size());
        for (VariableElement param : method.getParameters()) {
            AnnotationMirror grant = findAnnotation(param, GRANT_FROM);
            roots.add(grant != null ? readStringAnnotationValue(grant, "root") : null);
        }
        return roots;
    }

    private ExecutableElement resolveOverride(
            TypeElement contract,
            String serviceBinaryName,
            String sig,
            List<ExecutableElement> candidates,
            TrackingErrorSink sink) {
        if (candidates.size() == 1) {
            return candidates.get(0);
        }
        for (ExecutableElement candidate : candidates) {
            if (candidate.getEnclosingElement().equals(contract)) {
                return candidate;
            }
        }
        List<ExecutableElement> mostSpecific = new ArrayList<>();
        for (ExecutableElement candidate : candidates) {
            TypeMirror candOwner = types.erasure(candidate.getEnclosingElement().asType());
            boolean dominatesAll = true;
            for (ExecutableElement other : candidates) {
                if (candidate.equals(other)) {
                    continue;
                }
                TypeMirror otherOwner = types.erasure(other.getEnclosingElement().asType());
                if (!types.isAssignable(candOwner, otherOwner)) {
                    dominatesAll = false;
                    break;
                }
            }
            if (dominatesAll) {
                mostSpecific.add(candidate);
            }
        }
        if (mostSpecific.size() == 1) {
            return mostSpecific.get(0);
        }
        boolean identicalReturn = true;
        TypeMirror firstRet = types.erasure(candidates.get(0).getReturnType());
        for (int i = 1; i < candidates.size(); i++) {
            if (!types.isSameType(firstRet, types.erasure(candidates.get(i).getReturnType()))) {
                identicalReturn = false;
                break;
            }
        }
        if (identicalReturn) {
            return candidates.stream()
                    .min(
                            Comparator.comparing(
                                    m -> elements.getBinaryName((TypeElement) m.getEnclosingElement()).toString()))
                    .orElseThrow();
        }
        List<ExecutableElement> covariant = new ArrayList<>();
        for (ExecutableElement candidate : candidates) {
            TypeMirror candRet = types.erasure(candidate.getReturnType());
            boolean narrowerThanAll = true;
            for (ExecutableElement other : candidates) {
                if (!types.isAssignable(candRet, types.erasure(other.getReturnType()))) {
                    narrowerThanAll = false;
                    break;
                }
            }
            if (narrowerThanAll) {
                covariant.add(candidate);
            }
        }
        if (covariant.size() == 1) {
            return covariant.get(0);
        }
        sink.error(
                contract,
                "portal service " + serviceBinaryName + " inherits conflicting methods for " + sig);
        return null;
    }

    private record CompiledMethod(
            NativeMethodSpec nativeSpec,
            PortalWireMethodDescriptor wireDescriptor,
            TypeElement returnedHandle) {}

    private CompiledMethod compileMethod(
            TypeElement owner,
            DeclaredType ownerType,
            String rootServiceBinaryName,
            String ownerBinaryName,
            ExecutableElement method,
            String constantName,
            Map<Integer, String> seenIds,
            boolean rejectHandlesAndCallbacks,
            boolean allowHandleReturn,
            boolean allowCallbacks,
            boolean isHandleMethod,
            JavaModelBoundaryClassifier classifier,
            TrackingErrorSink sink) {
        String methodName = method.getSimpleName().toString();
        if (!method.getTypeParameters().isEmpty()) {
            sink.error(
                    method,
                    "portal boundary " + ownerBinaryName + "." + methodName + ": generic methods are forbidden");
            return null;
        }
        List<? extends VariableElement> declaredParams = method.getParameters();
        List<String> erasedParamBinaryNames = new ArrayList<>(declaredParams.size());
        for (VariableElement param : declaredParams) {
            erasedParamBinaryNames.add(classifier.jvmBinaryName(types.erasure(param.asType())));
        }
        int id =
                isHandleMethod
                        ? PortalWireSchema.handleMethodId(
                                rootServiceBinaryName, ownerBinaryName, methodName, erasedParamBinaryNames)
                        : PortalWireSchema.methodId(ownerBinaryName, methodName, erasedParamBinaryNames);
        String label = ownerBinaryName + "." + erasedSignature(method, classifier);
        String previousSig = seenIds.putIfAbsent(id, label);
        if (previousSig != null) {
            sink.error(
                    method,
                    "portal method id collision on "
                            + rootServiceBinaryName
                            + ": "
                            + previousSig
                            + " and "
                            + label
                            + " both map to "
                            + id);
            return null;
        }

        ExecutableType resolvedMember = (ExecutableType) types.asMemberOf(ownerType, method);
        List<? extends TypeMirror> resolvedParamTypes = resolvedMember.getParameterTypes();
        TypeMirror resolvedReturnType = resolvedMember.getReturnType();

        boolean isSuspend =
                !declaredParams.isEmpty()
                        && KOTLIN_CONTINUATION.equals(erasedParamBinaryNames.get(declaredParams.size() - 1))
                        && "java.lang.Object".equals(classifier.jvmBinaryName(types.erasure(method.getReturnType())));
        int businessParamCount = isSuspend ? declaredParams.size() - 1 : declaredParams.size();
        TypeMirror effectiveReturnType =
                isSuspend
                        ? unwrapContinuationReturn(
                                ownerBinaryName,
                                methodName,
                                resolvedParamTypes.get(resolvedParamTypes.size() - 1),
                                method,
                                sink)
                        : resolvedReturnType;
        if (effectiveReturnType == null) {
            return null;
        }

        if (rejectHandlesAndCallbacks) {
            if (!checkNoHandleOrCallback(
                    effectiveReturnType, ownerBinaryName, methodName, "return", method, new HashSet<>(), sink)) {
                return null;
            }
            for (int i = 0; i < businessParamCount; i++) {
                if (!checkNoHandleOrCallback(
                        resolvedParamTypes.get(i),
                        ownerBinaryName,
                        methodName,
                        "parameter " + declaredParams.get(i).getSimpleName(),
                        declaredParams.get(i),
                        new HashSet<>(),
                        sink)) {
                    return null;
                }
            }
        }

        PathContext returnCtx = PathContext.Companion.returnType(ownerBinaryName, methodName);
        if (classifier.hasNullableTypeArgument(effectiveReturnType)
                || classifier.hasNullableTypeArgument(method.getReturnType())) {
            sink.error(
                    method,
                    "portal boundary " + returnCtx.getPath() + ": nullable generic type arguments are not supported");
            return null;
        }
        Kind.Result replyKind;
        if (isSuspend && isKotlinUnitOrVoid(effectiveReturnType)) {
            replyKind = Kind.UnitT.INSTANCE;
        } else {
            replyKind = classifier.classifyResult(effectiveReturnType, returnCtx, method);
        }
        boolean replyNullable =
                classifier.hasNullableAnnotation(method.getAnnotationMirrors())
                        || classifier.hasNullableTypeAnnotation(method.getReturnType())
                        || classifier.hasNullableTypeAnnotation(effectiveReturnType);
        if (replyNullable && effectiveReturnType.getKind().isPrimitive()) {
            sink.error(
                    method,
                    "portal boundary " + returnCtx.getPath() + ": primitive return type cannot be nullable");
            return null;
        }
        if (replyKind instanceof Kind.Blob && replyNullable) {
            sink.error(
                    method,
                    "portal PortalBlob return type must be non-null: " + ownerBinaryName + "." + methodName);
            return null;
        }
        TypeElement returnedHandle = null;
        if (replyKind instanceof Kind.HandleT) {
            if (!allowHandleReturn) {
                sink.error(
                        method,
                        "portal boundary "
                                + returnCtx.getPath()
                                + ": sub-handles (@PortalHandle returned from a @PortalHandle method) are deferred to v5.1");
                return null;
            }
            if (replyNullable) {
                sink.error(
                        method,
                        "portal @PortalHandle return type must be non-null: " + ownerBinaryName + "." + methodName);
                return null;
            }
            if (effectiveReturnType instanceof DeclaredType dt && dt.asElement() instanceof TypeElement te) {
                returnedHandle = te;
            }
        }

        List<NativeParamSpec> nativeParams = new ArrayList<>(businessParamCount);
        List<PortalWireParameterDescriptor> wireParams = new ArrayList<>(businessParamCount);
        int capabilityCount = 0;
        int inboundBlobCount = 0;
        int callbackSlotCount = 0;
        boolean hasScopedRoot = false;
        boolean paramsFailed = false;

        for (int i = 0; i < businessParamCount; i++) {
            VariableElement param = declaredParams.get(i);
            TypeMirror paramType = resolvedParamTypes.get(i);
            String paramName = param.getSimpleName().toString();
            PathContext paramCtx = PathContext.Companion.parameter(ownerBinaryName, methodName, paramName);
            if (classifier.hasNullableTypeArgument(paramType) || classifier.hasNullableTypeArgument(param.asType())) {
                sink.error(
                        param,
                        "portal boundary " + paramCtx.getPath() + ": nullable generic type arguments are not supported");
                paramsFailed = true;
                continue;
            }
            AnnotationMirror snapshotMirror = findAnnotation(param, INPUT_SNAPSHOT_ADAPTER);
            Integer snapshotMax =
                    snapshotMirror != null ? readIntAnnotationValue(snapshotMirror, "maximumBytes") : null;
            Kind.Parameter paramKind = classifier.classifyParameter(paramType, paramCtx, snapshotMax, param);
            if (paramKind == null) {
                paramsFailed = true;
                continue;
            }
            boolean nullable =
                    classifier.hasNullableOnElementOrType(param)
                            || classifier.hasNullableTypeAnnotation(paramType);
            if (nullable && paramType.getKind().isPrimitive()) {
                sink.error(
                        param,
                        "portal boundary " + paramCtx.getPath() + ": primitive parameter cannot be nullable");
                paramsFailed = true;
                continue;
            }
            if (paramKind instanceof Kind.ReadFd && nullable) {
                sink.error(
                        param,
                        "portal ReadFd parameter must be non-null: "
                                + ownerBinaryName
                                + "."
                                + methodName
                                + "."
                                + paramName);
                paramsFailed = true;
                continue;
            }
            if (paramKind instanceof Kind.Blob && nullable) {
                sink.error(
                        param,
                        "portal PortalBlob parameter must be non-null: "
                                + ownerBinaryName
                                + "."
                                + methodName
                                + "."
                                + paramName);
                paramsFailed = true;
                continue;
            }
            if (paramKind instanceof Kind.CallbackT) {
                if (nullable) {
                    sink.error(
                            param,
                            "portal @PortalCallback parameter must be non-null: "
                                    + ownerBinaryName
                                    + "."
                                    + methodName
                                    + "."
                                    + paramName);
                    paramsFailed = true;
                    continue;
                }
                callbackSlotCount++;
            }
            String grantRoot =
                    validateGrantRoot(
                            param,
                            paramKind,
                            nullable,
                            erasedParamBinaryNames.get(i),
                            ownerBinaryName,
                            methodName,
                            sink);
            if (grantRoot != null) {
                hasScopedRoot = true;
            }
            if (paramKind instanceof Kind.ReadFd) {
                capabilityCount++;
            } else if (paramKind instanceof Kind.Blob) {
                inboundBlobCount++;
            }
            boolean isPrimitiveParam = !isSuspend && paramType.getKind().isPrimitive();
            nativeParams.add(new NativeParamSpec(paramName, paramKind, nullable, isPrimitiveParam, grantRoot));
            wireParams.add(new PortalWireParameterDescriptor(paramName, paramKind, nullable, grantRoot));
        }
        if (paramsFailed || replyKind == null) {
            return null;
        }
        if (callbackSlotCount > 0) {
            if (!allowCallbacks || replyKind instanceof Kind.HandleT) {
                sink.error(
                        method,
                        "combining @PortalHandle and @PortalCallback on the same method is deferred to v5.1: "
                                + ownerBinaryName
                                + "."
                                + methodName);
                return null;
            }
            if (callbackSlotCount > MAX_CALLBACK_SLOTS_PER_METHOD) {
                sink.error(
                        method,
                        "portal method "
                                + ownerBinaryName
                                + "."
                                + methodName
                                + " declares "
                                + callbackSlotCount
                                + " @PortalCallback parameters, exceeding limit "
                                + MAX_CALLBACK_SLOTS_PER_METHOD);
                return null;
            }
        }
        if (hasScopedRoot) {
            for (int i = 0; i < nativeParams.size(); i++) {
                if (nativeParams.get(i).kind() instanceof Kind.ReadFd
                        && !BoundaryTypes.READ_FD.equals(erasedParamBinaryNames.get(i))) {
                    sink.error(
                            method,
                            "scoped Portal methods require directly declared ReadFd slots: "
                                    + ownerBinaryName
                                    + "."
                                    + methodName);
                    return null;
                }
            }
        }
        int outboundBlobCount = replyKind instanceof Kind.Blob ? 1 : 0;
        int totalFdSlots = capabilityCount + inboundBlobCount + outboundBlobCount;
        if (totalFdSlots > PortalCodec.MAX_FDS) {
            sink.error(
                    method,
                    "portal method "
                            + ownerBinaryName
                            + "."
                            + methodName
                            + " declares "
                            + totalFdSlots
                            + " FD slots ("
                            + capabilityCount
                            + " ReadFd, "
                            + inboundBlobCount
                            + " inbound PortalBlob, "
                            + outboundBlobCount
                            + " outbound PortalBlob), exceeding limit "
                            + PortalCodec.MAX_FDS);
            return null;
        }

        List<TypeElement> sortedThrown = collectSortedThrownTypes(method, ownerBinaryName, methodName, sink);
        if (sortedThrown == null) {
            return null;
        }
        List<String> exceptionBinaryNames =
                sortedThrown.stream().map(te -> elements.getBinaryName(te).toString()).toList();
        List<NativeCatchSpec> catchClauses = orderMostSpecificExceptionCatches(sortedThrown);
        boolean replyPrimitive = !isSuspend && effectiveReturnType.getKind().isPrimitive();

        NativeMethodSpec nativeSpec =
                new NativeMethodSpec(
                        id,
                        methodName,
                        constantName,
                        nativeParams,
                        replyKind,
                        replyNullable,
                        replyPrimitive,
                        isSuspend,
                        catchClauses);
        PortalWireMethodDescriptor wireDescriptor =
                new PortalWireMethodDescriptor(
                        id,
                        methodName,
                        wireParams,
                        new PortalWireReplyDescriptor(replyKind, replyNullable),
                        exceptionBinaryNames);
        return new CompiledMethod(nativeSpec, wireDescriptor, returnedHandle);
    }

    private boolean checkNoHandleOrCallback(
            TypeMirror mirror,
            String serviceBinaryName,
            String methodName,
            String position,
            Element anchor,
            Set<String> visited,
            TrackingErrorSink sink) {
        if (mirror == null) {
            return true;
        }
        if (mirror instanceof ArrayType at) {
            return checkNoHandleOrCallback(
                    at.getComponentType(), serviceBinaryName, methodName, position, anchor, visited, sink);
        }
        if (mirror instanceof WildcardType wt) {
            if (!checkNoHandleOrCallback(
                    wt.getExtendsBound(), serviceBinaryName, methodName, position, anchor, visited, sink)) {
                return false;
            }
            return checkNoHandleOrCallback(
                    wt.getSuperBound(), serviceBinaryName, methodName, position, anchor, visited, sink);
        }
        if (!(mirror instanceof DeclaredType dt) || !(dt.asElement() instanceof TypeElement te)) {
            return true;
        }
        String binaryName = elements.getBinaryName(te).toString();
        if (JavaModelBoundaryClassifier.hasAnnotationNamed(te, PORTAL_HANDLE)) {
            sink.error(
                    anchor,
                    "@PortalNativeEntrypoint does not support @PortalHandle in "
                            + serviceBinaryName
                            + "."
                            + methodName
                            + " ("
                            + position
                            + ": "
                            + binaryName
                            + ")");
            return false;
        }
        if (JavaModelBoundaryClassifier.hasAnnotationNamed(te, PORTAL_CALLBACK)) {
            sink.error(
                    anchor,
                    "@PortalNativeEntrypoint does not support @PortalCallback in "
                            + serviceBinaryName
                            + "."
                            + methodName
                            + " ("
                            + position
                            + ": "
                            + binaryName
                            + ")");
            return false;
        }
        for (TypeMirror arg : dt.getTypeArguments()) {
            if (!checkNoHandleOrCallback(arg, serviceBinaryName, methodName, position, anchor, visited, sink)) {
                return false;
            }
        }
        if (visited.add(binaryName)) {
            for (TypeMirror superMirror : te.getInterfaces()) {
                if (!checkNoHandleOrCallback(
                        superMirror, serviceBinaryName, methodName, position, anchor, visited, sink)) {
                    return false;
                }
            }
        }
        return true;
    }

    private String validateGrantRoot(
            VariableElement param,
            Kind.Parameter kind,
            boolean nullable,
            String erasedBinaryName,
            String serviceBinaryName,
            String methodName,
            TrackingErrorSink sink) {
        AnnotationMirror grant = findAnnotation(param, GRANT_FROM);
        if (grant == null) {
            return null;
        }
        String root = readStringAnnotationValue(grant, "root");
        if (root == null) {
            return null;
        }
        try {
            var _ = new PortalGrantRootId(root);
        } catch (IllegalArgumentException invalid) {
            sink.error(param, invalid.getMessage());
            return null;
        }
        if (!(kind instanceof Kind.ReadFd) || !BoundaryTypes.READ_FD.equals(erasedBinaryName) || nullable) {
            sink.error(
                    param,
                    "portal grant root requires a direct non-null Capability.ReadFd: "
                            + serviceBinaryName
                            + "."
                            + methodName
                            + "."
                            + param.getSimpleName());
            return null;
        }
        return root;
    }

    private TypeMirror unwrapContinuationReturn(
            String serviceBinaryName,
            String methodName,
            TypeMirror continuationMirror,
            Element anchor,
            TrackingErrorSink sink) {
        if (!(continuationMirror instanceof DeclaredType dt) || dt.getTypeArguments().size() != 1) {
            sink.error(
                    anchor,
                    "portal suspend method "
                            + serviceBinaryName
                            + "."
                            + methodName
                            + " requires parameterized Continuation<? super T>");
            return null;
        }
        TypeMirror arg = dt.getTypeArguments().get(0);
        if (arg instanceof WildcardType wt) {
            if (wt.getSuperBound() == null) {
                sink.error(
                        anchor,
                        "portal suspend method "
                                + serviceBinaryName
                                + "."
                                + methodName
                                + " Continuation wildcard must have a single lower bound: "
                                + arg);
                return null;
            }
            return wt.getSuperBound();
        }
        return arg;
    }

    private boolean isKotlinUnitOrVoid(TypeMirror mirror) {
        if (mirror.getKind() == TypeKind.VOID) {
            return true;
        }
        if (mirror instanceof DeclaredType dt && dt.asElement() instanceof TypeElement te) {
            String qn = te.getQualifiedName().toString();
            return "java.lang.Void".equals(qn) || KOTLIN_UNIT.equals(qn);
        }
        return false;
    }

    private List<TypeElement> collectSortedThrownTypes(
            ExecutableElement method,
            String serviceBinaryName,
            String methodName,
            TrackingErrorSink sink) {
        List<TypeElement> thrown = new ArrayList<>();
        for (TypeMirror tm : method.getThrownTypes()) {
            TypeMirror erased = types.erasure(tm);
            if (!(erased instanceof DeclaredType dt) || !(dt.asElement() instanceof TypeElement te)) {
                sink.error(
                        method,
                        "portal method "
                                + serviceBinaryName
                                + "."
                                + methodName
                                + " declares unsupported thrown type: "
                                + tm);
                return null;
            }
            boolean isException = exceptionType != null && types.isAssignable(te.asType(), exceptionType);
            boolean isError = errorType != null && types.isAssignable(te.asType(), errorType);
            if (!isException && !isError) {
                sink.error(
                        method,
                        "portal method "
                                + serviceBinaryName
                                + "."
                                + methodName
                                + " declares unsupported non-Exception checked Throwable: "
                                + elements.getBinaryName(te));
                return null;
            }
            thrown.add(te);
        }
        thrown.sort(Comparator.comparing(te -> elements.getBinaryName(te).toString()));
        return thrown;
    }

    private List<NativeCatchSpec> orderMostSpecificExceptionCatches(List<TypeElement> sortedThrown) {
        record IndexedException(int index, TypeElement type) {}
        List<IndexedException> remaining = new ArrayList<>();
        Set<String> seenBinaryNames = new HashSet<>();
        for (int i = 0; i < sortedThrown.size(); i++) {
            TypeElement te = sortedThrown.get(i);
            if (exceptionType != null
                    && types.isAssignable(te.asType(), exceptionType)
                    && seenBinaryNames.add(elements.getBinaryName(te).toString())) {
                remaining.add(new IndexedException(i, te));
            }
        }
        List<NativeCatchSpec> ordered = new ArrayList<>(remaining.size());
        while (!remaining.isEmpty()) {
            int pick = 0;
            for (int i = 0; i < remaining.size(); i++) {
                IndexedException candidate = remaining.get(i);
                boolean isMostSpecific = true;
                for (IndexedException other : remaining) {
                    if (other == candidate) {
                        continue;
                    }
                    if (types.isAssignable(other.type().asType(), candidate.type().asType())) {
                        isMostSpecific = false;
                        break;
                    }
                }
                if (isMostSpecific) {
                    pick = i;
                    break;
                }
            }
            IndexedException chosen = remaining.remove(pick);
            ordered.add(
                    new NativeCatchSpec(
                            chosen.index(),
                            JavaModelBoundaryClassifier.boundaryTypeName(elements, chosen.type())));
        }
        return List.copyOf(ordered);
    }

    private String erasedSignature(ExecutableElement method, JavaModelBoundaryClassifier classifier) {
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

    private AnnotationMirror findAnnotation(Element element, String qualifiedName) {
        for (AnnotationMirror mirror : element.getAnnotationMirrors()) {
            if (mirror.getAnnotationType().asElement() instanceof TypeElement te
                    && te.getQualifiedName().contentEquals(qualifiedName)) {
                return mirror;
            }
        }
        return null;
    }

    private Integer readIntAnnotationValue(AnnotationMirror mirror, String memberName) {
        for (Map.Entry<? extends ExecutableElement, ? extends AnnotationValue> entry :
                elements.getElementValuesWithDefaults(mirror).entrySet()) {
            if (entry.getKey().getSimpleName().contentEquals(memberName)
                    && entry.getValue().getValue() instanceof Integer value) {
                return value;
            }
        }
        return null;
    }

    private String readStringAnnotationValue(AnnotationMirror mirror, String memberName) {
        for (Map.Entry<? extends ExecutableElement, ? extends AnnotationValue> entry :
                elements.getElementValuesWithDefaults(mirror).entrySet()) {
            if (entry.getKey().getSimpleName().contentEquals(memberName)
                    && entry.getValue().getValue() instanceof String value) {
                return value;
            }
        }
        return null;
    }

    private static final class TrackingErrorSink implements ErrorSink {
        private final ErrorSink delegate;
        private boolean errors;

        TrackingErrorSink(ErrorSink delegate) {
            this.delegate = Objects.requireNonNull(delegate, "delegate");
        }

        @Override
        public void error(Element anchor, String message) {
            this.errors = true;
            delegate.error(anchor, message);
        }

        boolean hasErrors() {
            return errors;
        }
    }
}
