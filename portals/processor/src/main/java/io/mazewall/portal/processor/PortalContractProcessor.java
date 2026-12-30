// @ref: docs/architecture/portals.md
package io.mazewall.portal.processor;

import io.mazewall.portal.processor.internal.JavaModelContractAnalyzer;
import java.util.Set;
import javax.annotation.processing.AbstractProcessor;
import javax.annotation.processing.RoundEnvironment;
import javax.annotation.processing.SupportedAnnotationTypes;
import javax.annotation.processing.SupportedSourceVersion;
import javax.lang.model.SourceVersion;
import javax.lang.model.element.Element;
import javax.lang.model.element.TypeElement;
import javax.tools.Diagnostic;

/**
 * Build-agnostic JSR-269 annotation processor validating {@link PortalContract} interfaces at
 * {@code javac} time against the shared {@code BoundaryTypes} and {@code RuntimeSchemaCompiler}
 * contract rules via {@link JavaModelContractAnalyzer}.
 */
@SupportedAnnotationTypes("io.mazewall.portal.processor.PortalContract")
@SupportedSourceVersion(SourceVersion.RELEASE_25)
public final class PortalContractProcessor extends AbstractProcessor {
    public PortalContractProcessor() {}

    @Override
    public boolean process(Set<? extends TypeElement> annotations, RoundEnvironment roundEnv) {
        if (annotations.isEmpty()) {
            return false;
        }
        JavaModelContractAnalyzer analyzer =
                new JavaModelContractAnalyzer(
                        processingEnv.getElementUtils(), processingEnv.getTypeUtils());
        for (Element element : roundEnv.getElementsAnnotatedWith(PortalContract.class)) {
            if (element instanceof TypeElement contract) {
                var _ = analyzer.analyze(contract, false, this::error);
            } else {
                error(element, "@PortalContract may only be applied to a public interface");
            }
        }
        return false;
    }

    private void error(Element element, String message) {
        processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR, message, element);
    }
}
