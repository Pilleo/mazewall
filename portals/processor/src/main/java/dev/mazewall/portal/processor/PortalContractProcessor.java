// @ref: docs/architecture/portals.md
package dev.mazewall.portal.processor;

import dev.mazewall.portal.PortalCallback;
import dev.mazewall.portal.PortalHandle;
import dev.mazewall.portal.processor.internal.JavaModelBoundaryClassifier;
import dev.mazewall.portal.processor.internal.JavaModelBoundaryClassifier.ErrorSink;
import dev.mazewall.portal.processor.internal.JavaModelContractAnalyzer;
import dev.mazewall.portal.processor.internal.JavaModelContractAnalyzer.ContractExtensions;
import dev.mazewall.portal.spi.schema.PortalWireHandleDescriptor;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.annotation.processing.AbstractProcessor;
import javax.annotation.processing.RoundEnvironment;
import javax.annotation.processing.SupportedAnnotationTypes;
import javax.annotation.processing.SupportedSourceVersion;
import javax.lang.model.SourceVersion;
import javax.lang.model.element.Element;
import javax.lang.model.element.TypeElement;
import javax.lang.model.util.Elements;
import javax.lang.model.util.Types;
import javax.tools.Diagnostic;

/**
 * Build-agnostic JSR-269 annotation processor validating {@link PortalContract},
 * {@link PortalHandle}, and {@link PortalCallback} interfaces at {@code javac} time against the
 * shared {@code BoundaryTypes} and {@code RuntimeSchemaCompiler} contract rules via
 * {@link JavaModelContractAnalyzer}.
 */
@SupportedAnnotationTypes({
    "dev.mazewall.portal.processor.PortalContract",
    "dev.mazewall.portal.PortalCallback",
    "dev.mazewall.portal.PortalHandle"
})
@SupportedSourceVersion(SourceVersion.RELEASE_25)
public final class PortalContractProcessor extends AbstractProcessor {
    public PortalContractProcessor() {}

    @Override
    public boolean process(Set<? extends TypeElement> annotations, RoundEnvironment roundEnv) {
        if (annotations.isEmpty()) {
            return false;
        }
        Elements elements = processingEnv.getElementUtils();
        Types types = processingEnv.getTypeUtils();
        Set<String> validatedCallbacks = new HashSet<>();
        Set<String> validatedHandles = new HashSet<>();
        PortalCallbackValidator callbackValidator = new PortalCallbackValidator(elements, types, validatedCallbacks);
        PortalHandleContractValidator handleValidator = new PortalHandleContractValidator(elements, types, validatedHandles);
        JavaModelContractAnalyzer analyzer = new JavaModelContractAnalyzer(elements, types);
        ContractExtensions extensions =
                new ContractExtensions() {
                    @Override
                    public JavaModelBoundaryClassifier.CallbackClassifier callbackClassifier() {
                        return callbackValidator;
                    }

                    @Override
                    public JavaModelBoundaryClassifier.HandleClassifier handleClassifier() {
                        return handleValidator;
                    }

                    @Override
                    public List<PortalWireHandleDescriptor> compileHandles(
                            TypeElement rootService,
                            String rootServiceBinaryName,
                            List<TypeElement> returnedHandles,
                            Map<Integer, String> seenIds,
                            JavaModelContractAnalyzer contractAnalyzer,
                            JavaModelBoundaryClassifier classifier,
                            ErrorSink errorSink) {
                        return handleValidator.compileHandles(
                                rootServiceBinaryName,
                                returnedHandles,
                                seenIds,
                                contractAnalyzer,
                                classifier,
                                errorSink);
                    }
                };

        for (Element element : roundEnv.getElementsAnnotatedWith(PortalContract.class)) {
            if (element instanceof TypeElement contract) {
                var _ = analyzer.analyze(contract, false, extensions, this::error);
            } else {
                error(element, "@PortalContract may only be applied to a public interface");
            }
        }
        for (Element element : roundEnv.getElementsAnnotatedWith(PortalHandle.class)) {
            if (element instanceof TypeElement handleType) {
                handleValidator.validateStandalone(handleType, analyzer, callbackValidator, this::error);
            } else {
                error(element, "@PortalHandle may only be applied to a public interface");
            }
        }
        for (Element element : roundEnv.getElementsAnnotatedWith(PortalCallback.class)) {
            if (element instanceof TypeElement callbackType) {
                callbackValidator.validateStandalone(callbackType, this::error);
            } else {
                error(element, "@PortalCallback may only be applied to a public interface");
            }
        }
        return false;
    }

    private void error(Element element, String message) {
        processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR, message, element);
    }
}
