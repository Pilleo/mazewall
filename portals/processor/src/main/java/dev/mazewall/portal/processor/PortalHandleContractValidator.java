// @ref: docs/architecture/portals.md
package dev.mazewall.portal.processor;

import dev.mazewall.portal.processor.internal.JavaModelBoundaryClassifier;
import dev.mazewall.portal.processor.internal.JavaModelBoundaryClassifier.ErrorSink;
import dev.mazewall.portal.processor.internal.JavaModelContractAnalyzer;
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind;
import dev.mazewall.portal.spi.schema.BoundaryTypes.PathContext;
import dev.mazewall.portal.spi.schema.PortalWireHandleDescriptor;
import dev.mazewall.portal.spi.schema.PortalWireMethodDescriptor;
import dev.mazewall.portal.spi.schema.PortalWireSchema;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.TypeElement;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.util.Elements;
import javax.lang.model.util.Types;

/**
 * Compile-time JSR-269 validator for {@code @PortalHandle} interfaces with exact parity against
 * {@code BoundaryTypes.validateHandleInterface} and {@code RuntimeSchemaCompiler.compileHandles}.
 */
final class PortalHandleContractValidator implements JavaModelBoundaryClassifier.HandleClassifier {
    static final int MAX_HANDLE_METHODS = 64;

    private final Elements elements;
    private final Types types;
    private final TypeMirror autoCloseableType;
    private final Set<String> validatedHandles;

    PortalHandleContractValidator(Elements elements, Types types, Set<String> validatedHandles) {
        this.elements = elements;
        this.types = types;
        TypeElement ac = elements.getTypeElement("java.lang.AutoCloseable");
        this.autoCloseableType = ac != null ? ac.asType() : null;
        this.validatedHandles = validatedHandles;
    }

    @Override
    public Kind.HandleT classify(
            TypeElement handleInterface,
            PathContext ctx,
            JavaModelBoundaryClassifier classifier,
            Element anchor) {
        if (!validateHandleHeader(handleInterface, ctx, classifier, classifier.errorSink(), anchor)) {
            return null;
        }
        return new Kind.HandleT(JavaModelBoundaryClassifier.boundaryTypeName(elements, handleInterface));
    }

    List<PortalWireHandleDescriptor> compileHandles(
            String rootServiceBinaryName,
            List<TypeElement> returnedHandles,
            Map<Integer, String> seenIds,
            JavaModelContractAnalyzer analyzer,
            JavaModelBoundaryClassifier classifier,
            ErrorSink errorSink) {
        Map<String, TypeElement> distinctByBinaryName = new LinkedHashMap<>();
        for (TypeElement handle : returnedHandles) {
            distinctByBinaryName.putIfAbsent(elements.getBinaryName(handle).toString(), handle);
        }
        List<TypeElement> sorted = new ArrayList<>(distinctByBinaryName.values());
        sorted.sort(Comparator.comparing(te -> elements.getBinaryName(te).toString()));

        Map<Integer, String> seenTypeIds = new HashMap<>();
        List<PortalWireHandleDescriptor> descriptors = new ArrayList<>(sorted.size());
        for (TypeElement handle : sorted) {
            String handleBinaryName = elements.getBinaryName(handle).toString();
            validatedHandles.add(handleBinaryName);
            int typeId = PortalWireSchema.handleTypeId(rootServiceBinaryName, handleBinaryName);
            String previousType = seenTypeIds.putIfAbsent(typeId, handleBinaryName);
            if (previousType != null) {
                errorSink.error(
                        handle,
                        "portal handle type id collision on "
                                + rootServiceBinaryName
                                + ": "
                                + previousType
                                + " and "
                                + handleBinaryName
                                + " both map to "
                                + typeId);
                continue;
            }
            PortalWireHandleDescriptor descriptor =
                    compileHandleMethods(
                            rootServiceBinaryName, handle, handleBinaryName, typeId, seenIds, analyzer, classifier, errorSink);
            if (descriptor != null) {
                descriptors.add(descriptor);
            }
        }
        return List.copyOf(descriptors);
    }

    void validateStandalone(
            TypeElement handleInterface,
            JavaModelContractAnalyzer analyzer,
            PortalCallbackValidator callbackValidator,
            ErrorSink errorSink) {
        String handleBinaryName = elements.getBinaryName(handleInterface).toString();
        if (!validatedHandles.add(handleBinaryName)) {
            return;
        }
        JavaModelBoundaryClassifier classifier =
                new JavaModelBoundaryClassifier(elements, types, errorSink, callbackValidator, this);
        PathContext ctx = PathContext.Companion.unspecified(handleBinaryName);
        if (!validateHandleHeader(handleInterface, ctx, classifier, errorSink, handleInterface)) {
            return;
        }
        int typeId = PortalWireSchema.handleTypeId("<standalone>", handleBinaryName);
        var _ =
                compileHandleMethods(
                        "<standalone>",
                        handleInterface,
                        handleBinaryName,
                        typeId,
                        new HashMap<>(),
                        analyzer,
                        classifier,
                        errorSink);
    }

    private PortalWireHandleDescriptor compileHandleMethods(
            String rootServiceBinaryName,
            TypeElement handleInterface,
            String handleBinaryName,
            int typeId,
            Map<Integer, String> seenIds,
            JavaModelContractAnalyzer analyzer,
            JavaModelBoundaryClassifier classifier,
            ErrorSink errorSink) {
        List<ExecutableElement> methods =
                analyzer.resolveEffectiveMethods(handleInterface, handleBinaryName, true, classifier, errorSink);
        if (methods.isEmpty()) {
            errorSink.error(
                    handleInterface,
                    "portal @PortalHandle interface "
                            + handleBinaryName
                            + " must declare at least 1 business method besides close()");
            return null;
        }
        if (methods.size() > MAX_HANDLE_METHODS) {
            errorSink.error(
                    handleInterface,
                    "portal @PortalHandle interface "
                            + handleBinaryName
                            + " declares "
                            + methods.size()
                            + " business methods, exceeding limit "
                            + MAX_HANDLE_METHODS);
            return null;
        }
        List<PortalWireMethodDescriptor> wireMethods = new ArrayList<>(methods.size());
        for (ExecutableElement method : methods) {
            PortalWireMethodDescriptor wireMethod =
                    analyzer.compileHandleMethod(
                            rootServiceBinaryName, handleInterface, method, seenIds, classifier, errorSink);
            if (wireMethod != null) {
                wireMethods.add(wireMethod);
            }
        }
        return new PortalWireHandleDescriptor(handleBinaryName, typeId, List.copyOf(wireMethods));
    }

    private boolean validateHandleHeader(
            TypeElement handleInterface,
            PathContext ctx,
            JavaModelBoundaryClassifier classifier,
            ErrorSink errors,
            Element anchor) {
        String binaryName = elements.getBinaryName(handleInterface).toString();
        if (handleInterface.getKind() != ElementKind.INTERFACE) {
            errors.error(
                    anchor,
                    "portal boundary " + ctx.getPath() + ": @PortalHandle type " + binaryName + " must be an interface");
            return false;
        }
        if (!classifier.validateVisibility(handleInterface, ctx, anchor)) {
            return false;
        }
        if (!handleInterface.getTypeParameters().isEmpty()) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": generic @PortalHandle interface "
                            + binaryName
                            + " is not supported");
            return false;
        }
        if (handleInterface.getModifiers().contains(Modifier.SEALED)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": sealed @PortalHandle interface "
                            + binaryName
                            + " is not supported");
            return false;
        }
        if (JavaModelBoundaryClassifier.hasAnnotationNamed(handleInterface, JavaModelBoundaryClassifier.PORTAL_CALLBACK)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": @PortalHandle interface "
                            + binaryName
                            + " cannot also be annotated with @PortalCallback");
            return false;
        }
        if (autoCloseableType == null
                || !types.isAssignable(types.erasure(handleInterface.asType()), autoCloseableType)) {
            errors.error(
                    anchor,
                    "portal boundary "
                            + ctx.getPath()
                            + ": @PortalHandle interface "
                            + binaryName
                            + " must extend java.lang.AutoCloseable");
            return false;
        }
        return true;
    }
}
