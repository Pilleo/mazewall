// @ref: docs/architecture/portals.md
package dev.mazewall.portal.processor;

import dev.mazewall.portal.processor.internal.JavaModelBoundaryClassifier;
import dev.mazewall.portal.processor.internal.JavaModelContractAnalyzer;
import dev.mazewall.portal.processor.internal.JavaModelContractAnalyzer.AnalyzedContract;
import dev.mazewall.portal.processor.internal.NativeWorkerModel.NativeWorkerSpec;
import dev.mazewall.portal.processor.internal.PortalNativeDispatcherEmitter;
import dev.mazewall.portal.spi.schema.BoundaryTypeName;
import java.io.IOException;
import java.io.Writer;
import java.util.HashSet;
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
import javax.lang.model.element.PackageElement;
import javax.lang.model.element.TypeElement;
import javax.lang.model.type.DeclaredType;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.util.Elements;
import javax.lang.model.util.Types;
import javax.tools.Diagnostic;
import javax.tools.JavaFileObject;

/**
 * Build-agnostic JSR-269 annotation processor generating zero-reflection Path A
 * {@code PortalNativeDispatcher} and {@code main(String[])} entrypoints from
 * {@link PortalNativeEntrypoint}.
 */
@SupportedAnnotationTypes("dev.mazewall.portal.processor.PortalNativeEntrypoint")
@SupportedSourceVersion(SourceVersion.RELEASE_25)
public final class PortalNativeEntrypointProcessor extends AbstractProcessor {
    private static final String ENTRYPOINT_ANNOTATION =
            "dev.mazewall.portal.processor.PortalNativeEntrypoint";
    private final Set<String> emittedQualifiedNames = new HashSet<>();

    public PortalNativeEntrypointProcessor() {}

    @Override
    public boolean process(Set<? extends TypeElement> annotations, RoundEnvironment roundEnv) {
        if (annotations.isEmpty()) {
            return false;
        }
        Elements elements = processingEnv.getElementUtils();
        Types types = processingEnv.getTypeUtils();
        JavaModelContractAnalyzer analyzer = new JavaModelContractAnalyzer(elements, types);
        JavaModelBoundaryClassifier classifier =
                new JavaModelBoundaryClassifier(elements, types, this::error);

        for (Element element : roundEnv.getElementsAnnotatedWith(PortalNativeEntrypoint.class)) {
            if (!(element instanceof TypeElement annotated)) {
                error(element, "@PortalNativeEntrypoint may only be applied to a class or interface");
                continue;
            }
            processEntrypoint(annotated, elements, types, analyzer, classifier);
        }
        return false;
    }

    private void processEntrypoint(
            TypeElement annotated,
            Elements elements,
            Types types,
            JavaModelContractAnalyzer analyzer,
            JavaModelBoundaryClassifier classifier) {
        AnnotationMirror mirror = findEntrypointMirror(annotated);
        if (mirror == null) {
            return;
        }
        TypeElement contract = readTypeElementValue(mirror, "contract", elements);
        if (contract == null) {
            error(annotated, "@PortalNativeEntrypoint.contract() must reference a public portal contract interface");
            return;
        }
        TypeMirror implMirror = readTypeMirrorValue(mirror, "implementation", elements);
        if (!(implMirror instanceof DeclaredType implDt) || !(implDt.asElement() instanceof TypeElement explicitImpl)) {
            error(
                    annotated,
                    "@PortalNativeEntrypoint.implementation() must reference a concrete class, got: " + implMirror);
            return;
        }
        TypeElement impl =
                explicitImpl.getQualifiedName().contentEquals("java.lang.Void") ? annotated : explicitImpl;
        String customClassName = readStringValue(mirror, "className", elements);

        PackageElement targetPkg = elements.getPackageOf(annotated);
        String generatedPackage = targetPkg.isUnnamed() ? "" : targetPkg.getQualifiedName().toString();

        if (JavaModelBoundaryClassifier.hasAnnotationNamed(annotated, JavaModelBoundaryClassifier.PORTAL_HANDLE)
                || JavaModelBoundaryClassifier.hasAnnotationNamed(impl, JavaModelBoundaryClassifier.PORTAL_HANDLE)) {
            error(annotated, "@PortalNativeEntrypoint does not support @PortalHandle types");
            return;
        }
        if (JavaModelBoundaryClassifier.hasAnnotationNamed(annotated, JavaModelBoundaryClassifier.PORTAL_CALLBACK)
                || JavaModelBoundaryClassifier.hasAnnotationNamed(impl, JavaModelBoundaryClassifier.PORTAL_CALLBACK)) {
            error(annotated, "@PortalNativeEntrypoint does not support @PortalCallback types");
            return;
        }

        AnalyzedContract analyzed = analyzer.analyze(contract, true, this::error);
        if (analyzed == null) {
            return;
        }
        if (!validateImplementation(annotated, contract, impl, generatedPackage, elements, types, classifier)) {
            return;
        }
        String simpleName = resolveGeneratedSimpleName(analyzed.contractTypeName(), customClassName, annotated);
        if (simpleName == null) {
            return;
        }

        NativeWorkerSpec spec =
                new NativeWorkerSpec(
                        generatedPackage,
                        simpleName,
                        analyzed.contractTypeName(),
                        JavaModelBoundaryClassifier.boundaryTypeName(elements, impl),
                        analyzed.schemaFingerprint(),
                        analyzed.methods());
        String qualifiedName = spec.generatedQualifiedName();
        if (!emittedQualifiedNames.add(qualifiedName)) {
            error(
                    annotated,
                    "@PortalNativeEntrypoint generated class name collision: " + qualifiedName);
            return;
        }
        String source = PortalNativeDispatcherEmitter.emit(spec);
        try {
            JavaFileObject file = processingEnv.getFiler().createSourceFile(qualifiedName, annotated, contract, impl);
            try (Writer writer = file.openWriter()) {
                writer.write(source);
            }
        } catch (IOException ioe) {
            error(
                    annotated,
                    "failed to write generated native worker entrypoint " + qualifiedName + ": " + ioe.getMessage());
        }
    }

    private boolean validateImplementation(
            TypeElement annotated,
            TypeElement contract,
            TypeElement impl,
            String generatedPackage,
            Elements elements,
            Types types,
            JavaModelBoundaryClassifier classifier) {
        String implName = elements.getBinaryName(impl).toString();
        if (impl.getKind() != ElementKind.CLASS || impl.getModifiers().contains(Modifier.ABSTRACT)) {
            error(
                    annotated,
                    "@PortalNativeEntrypoint implementation " + implName + " must be a concrete class");
            return false;
        }
        if (!impl.getTypeParameters().isEmpty()) {
            error(
                    annotated,
                    "@PortalNativeEntrypoint implementation " + implName + " must not declare type parameters");
            return false;
        }
        NestingKind nesting = impl.getNestingKind();
        if (nesting == NestingKind.ANONYMOUS || nesting == NestingKind.LOCAL) {
            error(
                    annotated,
                    "@PortalNativeEntrypoint implementation "
                            + implName
                            + " must be a top-level or static nested class");
            return false;
        }
        if (nesting == NestingKind.MEMBER && !impl.getModifiers().contains(Modifier.STATIC)) {
            error(
                    annotated,
                    "@PortalNativeEntrypoint implementation " + implName + " must be static");
            return false;
        }
        PackageElement implPkg = elements.getPackageOf(impl);
        String implPkgName = implPkg.isUnnamed() ? "" : implPkg.getQualifiedName().toString();
        boolean samePackage = generatedPackage.equals(implPkgName);
        if (!isAccessibleFromPackage(impl, samePackage, elements, annotated, implName)) {
            return false;
        }
        if (!types.isAssignable(types.erasure(impl.asType()), types.erasure(contract.asType()))) {
            error(
                    annotated,
                    "@PortalNativeEntrypoint implementation "
                            + implName
                            + " does not implement contract "
                            + elements.getBinaryName(contract));
            return false;
        }
        ExecutableElement noArgCtor = findAccessibleNoArgConstructor(impl, samePackage);
        if (noArgCtor == null) {
            error(
                    annotated,
                    "@PortalNativeEntrypoint implementation "
                            + implName
                            + " must declare an accessible no-arg constructor");
            return false;
        }
        for (TypeMirror thrown : noArgCtor.getThrownTypes()) {
            if (classifier.isCheckedException(thrown)) {
                error(
                        annotated,
                        "@PortalNativeEntrypoint implementation "
                                + implName
                                + " no-arg constructor must not declare checked exception "
                                + thrown);
                return false;
            }
        }
        return true;
    }

    private boolean isAccessibleFromPackage(
            TypeElement impl,
            boolean samePackage,
            Elements elements,
            Element anchor,
            String implName) {
        Element current = impl;
        while (current instanceof TypeElement te) {
            Set<Modifier> mods = te.getModifiers();
            if (mods.contains(Modifier.PRIVATE)) {
                error(
                        anchor,
                        "@PortalNativeEntrypoint implementation "
                                + implName
                                + " is not accessible ("
                                + elements.getBinaryName(te)
                                + " is private)");
                return false;
            }
            if (!samePackage && !mods.contains(Modifier.PUBLIC)) {
                error(
                        anchor,
                        "@PortalNativeEntrypoint implementation "
                                + implName
                                + " must be public when referenced across packages ("
                                + elements.getBinaryName(te)
                                + " is not public)");
                return false;
            }
            current = te.getEnclosingElement();
        }
        return true;
    }

    private ExecutableElement findAccessibleNoArgConstructor(TypeElement impl, boolean samePackage) {
        for (Element enclosed : impl.getEnclosedElements()) {
            if (enclosed.getKind() != ElementKind.CONSTRUCTOR || !(enclosed instanceof ExecutableElement ctor)) {
                continue;
            }
            if (!ctor.getParameters().isEmpty()) {
                continue;
            }
            Set<Modifier> mods = ctor.getModifiers();
            if (mods.contains(Modifier.PRIVATE)) {
                return null;
            }
            if (!samePackage && !mods.contains(Modifier.PUBLIC)) {
                return null;
            }
            return ctor;
        }
        return null;
    }

    private String resolveGeneratedSimpleName(
            BoundaryTypeName contractName, String customClassName, Element anchor) {
        if (customClassName == null || customClassName.isEmpty()) {
            return String.join("", contractName.getSimpleNames()) + "NativeWorkerMain";
        }
        if (!SourceVersion.isIdentifier(customClassName) || SourceVersion.isKeyword(customClassName)) {
            error(
                    anchor,
                    "@PortalNativeEntrypoint.className() must be a valid simple Java identifier: '"
                            + customClassName
                            + "'");
            return null;
        }
        return customClassName;
    }

    private AnnotationMirror findEntrypointMirror(TypeElement annotated) {
        for (AnnotationMirror mirror : annotated.getAnnotationMirrors()) {
            if (mirror.getAnnotationType().asElement() instanceof TypeElement te
                    && te.getQualifiedName().contentEquals(ENTRYPOINT_ANNOTATION)) {
                return mirror;
            }
        }
        return null;
    }

    private TypeElement readTypeElementValue(
            AnnotationMirror mirror, String memberName, Elements elements) {
        TypeMirror tm = readTypeMirrorValue(mirror, memberName, elements);
        if (tm instanceof DeclaredType dt && dt.asElement() instanceof TypeElement te) {
            return te;
        }
        return null;
    }

    private TypeMirror readTypeMirrorValue(
            AnnotationMirror mirror, String memberName, Elements elements) {
        for (Map.Entry<? extends ExecutableElement, ? extends AnnotationValue> entry :
                elements.getElementValuesWithDefaults(mirror).entrySet()) {
            if (entry.getKey().getSimpleName().contentEquals(memberName)
                    && entry.getValue().getValue() instanceof TypeMirror tm) {
                return tm;
            }
        }
        return null;
    }

    private String readStringValue(AnnotationMirror mirror, String memberName, Elements elements) {
        for (Map.Entry<? extends ExecutableElement, ? extends AnnotationValue> entry :
                elements.getElementValuesWithDefaults(mirror).entrySet()) {
            if (entry.getKey().getSimpleName().contentEquals(memberName)
                    && entry.getValue().getValue() instanceof String value) {
                return value;
            }
        }
        return "";
    }

    private void error(Element element, String message) {
        processingEnv.getMessager().printMessage(Diagnostic.Kind.ERROR, message, element);
    }
}
