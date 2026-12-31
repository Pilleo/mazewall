package dev.mazewall.sbob.micronaut;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.mazewall.sbob.annotations.SbobScope;
import dev.mazewall.sbob.micronaut.internal.DryRunMicronautKernelBackend;
import dev.mazewall.sbob.micronaut.internal.NonServerStartupStageK1Listener;
import dev.mazewall.sbob.micronaut.internal.SbobScopeValidationVisitor;
import dev.mazewall.sbob.runtime.StageK1Receipt;
import dev.mazewall.sbob.schema.ExitCode;
import dev.mazewall.sbob.schema.JvmEffect;
import dev.mazewall.sbob.schema.SbobFailureException;
import dev.mazewall.sbob.schema.SbobJvmProfile;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.StartupEvent;
import io.micronaut.core.convert.ArgumentConversionContext;
import io.micronaut.core.convert.ConversionService;
import io.micronaut.core.convert.value.MutableConvertibleValues;
import io.micronaut.core.order.Ordered;
import io.micronaut.expressions.context.ExpressionCompilationContextFactory;
import io.micronaut.inject.annotation.AbstractAnnotationMetadataBuilder;
import io.micronaut.inject.annotation.MutableAnnotationMetadata;
import io.micronaut.inject.ast.ClassElement;
import io.micronaut.inject.ast.Element;
import io.micronaut.inject.ast.ElementFactory;
import io.micronaut.inject.ast.MethodElement;
import io.micronaut.inject.ast.annotation.ElementAnnotationMetadataFactory;
import io.micronaut.inject.visitor.VisitorContext;
import io.micronaut.inject.writer.GeneratedFile;
import jakarta.inject.Singleton;
import java.io.IOException;
import java.io.OutputStream;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

// @ref: docs/architecture/proposal-sbob-static-generator.md
class SbobMicronautBridgeTest {
    private static final String DEFAULT_SIG_ID =
            "dev/mazewall/sbob/micronaut/SbobMicronautBridgeTest$ScopedTarget#computeDefault(Ljava/lang/String;)Ljava/lang/String;";
    private static final String ZERO_SHA256 = "0".repeat(64);

    @Test
    void interceptsCustomAndDefaultSbobScopeAfterIdempotentStageK1AndFailsClosedOtherwise() {
        SbobJvmProfile profile = sampleProfile();
        SbobMicronautRuntimeContext explicitContext =
                new SbobMicronautRuntimeContext(
                        profile,
                        null,
                        Set.of(),
                        (Path) null,
                        false,
                        new DryRunMicronautKernelBackend(),
                        null);
        ExplicitContextHolder.current = explicitContext;

        try (ApplicationContext context =
                ApplicationContext.builder()
                        .deduceEnvironment(false)
                        .properties(java.util.Map.of("sbob.test.mode", "explicit"))
                        .start()) {
            SbobMicronautRuntimeContext resolvedCtx = context.getBean(SbobMicronautRuntimeContext.class);
            assertSame(explicitContext, resolvedCtx);
            assertTrue(resolvedCtx.isActive());
            assertNull(resolvedCtx.stageK1Receipt());

            SbobMicronautStageK1Listener listener = context.getBean(SbobMicronautStageK1Listener.class);
            assertEquals(Ordered.HIGHEST_PRECEDENCE, listener.getOrder());

            ScopedTarget target = context.getBean(ScopedTarget.class);
            SbobMicronautEnclaveDispatcher dispatcher = context.getBean(SbobMicronautEnclaveDispatcher.class);
            assertEquals(Set.of("custom-enclave", DEFAULT_SIG_ID), dispatcher.declaredEntrypointIds());
            assertNotNull(dispatcher.policyFor("custom-enclave"));

            SbobFailureException preK1 =
                    assertThrows(SbobFailureException.class, () -> target.computeCustom("hello"));
            assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, preK1.getExitCode());
            assertEquals(0, target.invocations.get());

            StageK1Receipt firstReceipt = listener.engageSteadyState(context);
            StageK1Receipt secondReceipt = listener.engageSteadyState(context);
            assertNotNull(firstReceipt);
            assertSame(firstReceipt, secondReceipt);
            assertSame(firstReceipt, resolvedCtx.stageK1Receipt());

            assertEquals("CUSTOM:HELLO", target.computeCustom("hello"));
            assertEquals("DEFAULT:WORLD", target.computeDefault("world"));
            assertEquals(2, target.invocations.get());

            SbobFailureException undeclared =
                    assertThrows(SbobFailureException.class, () -> target.computeUndeclared("nope"));
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, undeclared.getExitCode());
            assertEquals(2, target.invocations.get());
        } finally {
            ExplicitContextHolder.current = null;
        }
    }

    @Test
    void dormantContextIsNoOpByDefaultAndFailsClosedWhenRequireAgentIsTrue() {
        String previous = System.getProperty("sbob.micronaut.requireAgent");
        try {
            System.clearProperty("sbob.micronaut.requireAgent");
            try (ApplicationContext context =
                    ApplicationContext.builder()
                            .deduceEnvironment(false)
                            .start()) {
                SbobMicronautRuntimeContext runtimeContext = context.getBean(SbobMicronautRuntimeContext.class);
                assertFalse(runtimeContext.isActive());
                assertNull(runtimeContext.stageK1Receipt());

                SbobMicronautStageK1Listener listener = context.getBean(SbobMicronautStageK1Listener.class);
                assertNull(listener.engageSteadyState(context));

                SbobMicronautEnclaveDispatcher dispatcher = context.getBean(SbobMicronautEnclaveDispatcher.class);
                assertTrue(dispatcher.declaredEntrypointIds().isEmpty());
                SbobFailureException dispatchEx =
                        assertThrows(
                                SbobFailureException.class,
                                () -> dispatcher.execute("custom-enclave", () -> "blocked"));
                assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, dispatchEx.getExitCode());

                System.setProperty("sbob.micronaut.requireAgent", "true");
                SbobMicronautRuntimeContext nonHaltingDormant =
                        new SbobMicronautRuntimeContext(
                                null,
                                null,
                                Set.of(),
                                null,
                                false,
                                new DryRunMicronautKernelBackend(),
                                null);
                SbobMicronautStageK1Listener strictListener = new SbobMicronautStageK1Listener(nonHaltingDormant);
                SbobFailureException requiredEx =
                        assertThrows(SbobFailureException.class, () -> strictListener.engageSteadyState(context));
                assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, requiredEx.getExitCode());
            }
        } finally {
            if (previous == null) {
                System.clearProperty("sbob.micronaut.requireAgent");
            } else {
                System.setProperty("sbob.micronaut.requireAgent", previous);
            }
        }
    }

    @Test
    void enforcesLoggingOverridesPropagatesErrorsValidatesBackendAndNormalizesBlankScopeId() {
        SbobJvmProfile profile = sampleProfile();
        SbobJvmProfile writeDeniedProfile = sampleProfile(true);
        assertThrows(
                NullPointerException.class,
                () -> new SbobMicronautRuntimeContext(profile, null, Set.of(), null, false, null, null));

        for (String key :
                List.of(
                        "logger.config",
                        "logging.config",
                        "LOGGING_CONFIG",
                        "logback.configurationFile",
                        "log4j2.configurationFile",
                        "log4j.configurationFile",
                        "java.util.logging.config.file")) {
            SbobMicronautRuntimeContext ctx =
                    new SbobMicronautRuntimeContext(
                            writeDeniedProfile,
                            null,
                            Set.of(),
                            null,
                            false,
                            new DryRunMicronautKernelBackend(),
                            null);
            SbobMicronautStageK1Listener listener = new SbobMicronautStageK1Listener(ctx);
            try (ApplicationContext appCtx =
                    ApplicationContext.builder()
                            .deduceEnvironment(false)
                            .properties(java.util.Map.of(key, "file:///tmp/evil-logback.xml"))
                            .start()) {
                SbobFailureException ex =
                        assertThrows(SbobFailureException.class, () -> listener.engageSteadyState(appCtx));
                assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, ex.getExitCode());
            }
        }

        // Unresolved placeholder on logger.config must fail closed instead of being silently ignored.
        SbobMicronautRuntimeContext placeholderCtx =
                new SbobMicronautRuntimeContext(
                        writeDeniedProfile,
                        null,
                        Set.of(),
                        null,
                        false,
                        new DryRunMicronautKernelBackend(),
                        null);
        SbobMicronautStageK1Listener placeholderListener = new SbobMicronautStageK1Listener(placeholderCtx);
        try (ApplicationContext appCtx =
                ApplicationContext.builder()
                        .deduceEnvironment(false)
                        .properties(java.util.Map.of("logger.config", "${MISSING_SBOB_LOG_CFG}"))
                        .start()) {
            SbobFailureException ex =
                    assertThrows(SbobFailureException.class, () -> placeholderListener.engageSteadyState(appCtx));
            assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, ex.getExitCode());
        }

        // Fatal Error must propagate directly when haltOnFailure=false.
        dev.mazewall.sbob.runtime.KernelEnforcementBackend failingBackend =
                new dev.mazewall.sbob.runtime.KernelEnforcementBackend() {
                    @Override
                    public dev.mazewall.enforcer.api.KernelFeatureMatrix probeCapabilities() {
                        throw new AssertionError("fatal-probe-error");
                    }

                    @Override
                    public void installProcessSeccomp(
                            dev.mazewall.enforcer.api.Policy<
                                            ? extends dev.mazewall.enforcer.api.PolicyScope.ProcessWideSafe,
                                            ? extends dev.mazewall.enforcer.api.PolicyState.Uncompiled>
                                    policy) {}

                    @Override
                    public void applyProcessLandlockWriteAllowlist(
                            Set<? extends Path> writablePaths, boolean tsync) {}

                    @Override
                    public void applyPerTaskIoUringRestriction(boolean allowConnect) {}

                    @Override
                    public boolean hasActiveIoUringSqPollThread() {
                        return false;
                    }
                };
        SbobMicronautRuntimeContext errCtx =
                new SbobMicronautRuntimeContext(profile, null, Set.of(Path.of("/tmp")), null, false, failingBackend, null);
        assertThrows(
                UnsupportedOperationException.class,
                () -> errCtx.writableOverridePaths().add(Path.of("/")));
        SbobMicronautStageK1Listener errListener = new SbobMicronautStageK1Listener(errCtx);
        try (ApplicationContext appCtx =
                ApplicationContext.builder()
                        .deduceEnvironment(false)
                        .start()) {
            AssertionError propagated =
                    assertThrows(AssertionError.class, () -> errListener.engageSteadyState(appCtx));
            assertEquals("fatal-probe-error", propagated.getMessage());
        }

        // Blank @SbobScope id falls back consistently to the JVM method signature descriptor.
        SbobMicronautRuntimeContext blankCtx =
                new SbobMicronautRuntimeContext(
                        profile,
                        null,
                        Set.of(),
                        null,
                        false,
                        new DryRunMicronautKernelBackend(),
                        null);
        ExplicitContextHolder.current = blankCtx;
        try (ApplicationContext appCtx =
                ApplicationContext.builder()
                        .deduceEnvironment(false)
                        .properties(java.util.Map.of("sbob.test.mode", "explicit"))
                        .start()) {
            appCtx.getBean(SbobMicronautStageK1Listener.class).engageSteadyState(appCtx);
            WhitespaceScopeTarget blankTarget = appCtx.getBean(WhitespaceScopeTarget.class);
            SbobFailureException undeclared =
                    assertThrows(SbobFailureException.class, () -> blankTarget.computeBlank("x"));
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, undeclared.getExitCode());
            assertTrue(
                    undeclared.getMessage().contains(
                            "WhitespaceScopeTarget#computeBlank(Ljava/lang/String;)Ljava/lang/String;"));
        } finally {
            ExplicitContextHolder.current = null;
        }
    }

    @Test
    void enforcesDottedAliasesPropertySourceScanningAndNonServerRequireAgent() {
        SbobJvmProfile writeDeniedProfile = sampleProfile(true);
        for (String key :
                List.of(
                        "logback.configuration.file",
                        "log4j2.configuration.file",
                        "log4j.configuration.file",
                        "logging.fileName",
                        "LOGGING_FILENAME",
                        "logging.filePath")) {
            SbobMicronautRuntimeContext ctx =
                    new SbobMicronautRuntimeContext(
                            writeDeniedProfile,
                            null,
                            Set.of(),
                            null,
                            false,
                            new DryRunMicronautKernelBackend(),
                            null);
            SbobMicronautStageK1Listener listener = new SbobMicronautStageK1Listener(ctx);
            try (ApplicationContext appCtx =
                    ApplicationContext.builder()
                            .deduceEnvironment(false)
                            .properties(java.util.Map.of(key, "file:///tmp/evil-logback.xml"))
                            .start()) {
                SbobFailureException ex =
                        assertThrows(SbobFailureException.class, () -> listener.engageSteadyState(appCtx));
                assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, ex.getExitCode());
            }
        }

        String previous = System.getProperty("sbob.micronaut.requireAgent");
        try (ApplicationContext appCtx =
                ApplicationContext.builder()
                        .deduceEnvironment(false)
                        .start()) {
            System.setProperty("sbob.micronaut.requireAgent", "true");
            SbobMicronautRuntimeContext dormant =
                    new SbobMicronautRuntimeContext(
                            null,
                            null,
                            Set.of(),
                            null,
                            false,
                            new DryRunMicronautKernelBackend(),
                            null);
            SbobMicronautStageK1Listener stageK1 = new SbobMicronautStageK1Listener(dormant);
            NonServerStartupStageK1Listener nonServer =
                    new NonServerStartupStageK1Listener(dormant, stageK1);
            SbobFailureException ex =
                    assertThrows(
                            SbobFailureException.class,
                            () -> nonServer.onApplicationEvent(new StartupEvent(appCtx)));
            assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, ex.getExitCode());
        } finally {
            if (previous == null) {
                System.clearProperty("sbob.micronaut.requireAgent");
            } else {
                System.setProperty("sbob.micronaut.requireAgent", previous);
            }
        }
    }

    @Test
    void rejectsDirectScopeMetadataAndUninterceptableScopesAtCompileTime(@TempDir Path tempDir)
            throws IOException {
        assertCompileFails(
                tempDir,
                "DirectMetadataBean",
                """
                package testpkg;
                import dev.mazewall.sbob.micronaut.internal.SbobScopeMetadata;
                import jakarta.inject.Singleton;
                @Singleton
                public class DirectMetadataBean {
                    @SbobScopeMetadata(id = "trusted-enclave")
                    public String work() { return "x"; }
                }
                """,
                "@SbobScopeMetadata is internal");
        assertCompileFails(
                tempDir,
                "SpoofedBlankScopeBean",
                """
                package testpkg;
                import dev.mazewall.sbob.annotations.SbobScope;
                import dev.mazewall.sbob.micronaut.internal.SbobScopeMetadata;
                import jakarta.inject.Singleton;
                @Singleton
                public class SpoofedBlankScopeBean {
                    @SbobScopeMetadata(id = "trusted-enclave")
                    @SbobScope(id = "")
                    public String work() { return "x"; }
                }
                """,
                "@SbobScopeMetadata is internal");
        assertCompileFails(
                tempDir,
                "PrivateScopeBean",
                """
                package testpkg;
                import dev.mazewall.sbob.annotations.SbobScope;
                import jakarta.inject.Singleton;
                @Singleton
                public class PrivateScopeBean {
                    @SbobScope(id = "s")
                    private String work() { return "x"; }
                }
                """,
                "private method");
        assertCompileFails(
                tempDir,
                "FinalMethodScopeBean",
                """
                package testpkg;
                import dev.mazewall.sbob.annotations.SbobScope;
                import jakarta.inject.Singleton;
                @Singleton
                public class FinalMethodScopeBean {
                    @SbobScope(id = "s")
                    public final String work() { return "x"; }
                }
                """,
                "final method");
        assertCompileFails(
                tempDir,
                "StaticScopeBean",
                """
                package testpkg;
                import dev.mazewall.sbob.annotations.SbobScope;
                import jakarta.inject.Singleton;
                @Singleton
                public class StaticScopeBean {
                    @SbobScope(id = "s")
                    public static String work() { return "x"; }
                }
                """,
                "static method");
        assertCompileFails(
                tempDir,
                "FinalClassScopeBean",
                """
                package testpkg;
                import dev.mazewall.sbob.annotations.SbobScope;
                import jakarta.inject.Singleton;
                @Singleton
                public final class FinalClassScopeBean {
                    @SbobScope(id = "s")
                    public String work() { return "x"; }
                }
                """,
                "final class");
    }

    private static void assertCompileFails(
            Path tempDir,
            String simpleName,
            String source,
            String expectedDiagnostic)
            throws IOException {
        Path caseDir = Files.createDirectories(tempDir.resolve(simpleName));
        Path srcDir = Files.createDirectories(caseDir.resolve("src/testpkg"));
        Path outDir = Files.createDirectories(caseDir.resolve("out"));
        Path srcFile = srcDir.resolve(simpleName + ".java");
        Files.writeString(srcFile, source, StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "JDK javac compiler must be available for compile-time visitor tests");
        StringWriter diagnostics = new StringWriter();
        try (StandardJavaFileManager fileManager =
                compiler.getStandardFileManager(null, Locale.ROOT, StandardCharsets.UTF_8)) {
            Iterable<? extends JavaFileObject> units =
                    fileManager.getJavaFileObjectsFromPaths(List.of(srcFile));
            List<String> options =
                    List.of(
                            "-classpath",
                            System.getProperty("java.class.path"),
                            "-d",
                            outDir.toString(),
                            "-proc:full",
                            "-implicit:none");
            Boolean ok =
                    compiler.getTask(diagnostics, fileManager, null, options, null, units).call();
            assertFalse(
                    Boolean.TRUE.equals(ok),
                    "Expected compilation failure for " + simpleName + ", diagnostics: " + diagnostics);
            assertTrue(
                    diagnostics.toString().contains(expectedDiagnostic),
                    "Expected diagnostic containing '" + expectedDiagnostic + "' for " + simpleName + ", got: " + diagnostics);
        }
    }

    @Test
    void validatesNonJavacFallbackAgainstSpoofedAndMatchingScopeMetadata() {
        String scopeAnn = "dev.mazewall.sbob.annotations.SbobScope";
        String metadataAnn = "dev.mazewall.sbob.micronaut.internal.SbobScopeMetadata";
        SbobScopeValidationVisitor visitor = new SbobScopeValidationVisitor();

        MutableAnnotationMetadata directOnly = new MutableAnnotationMetadata();
        directOnly.addDeclaredAnnotation(metadataAnn, Map.of("id", "trusted"));
        directOnly.addAnnotation(metadataAnn, Map.of("id", "trusted"));
        assertFallbackFails(visitor, directOnly);

        MutableAnnotationMetadata spoofedBlank = new MutableAnnotationMetadata();
        spoofedBlank.addDeclaredAnnotation(metadataAnn, Map.of("id", "trusted"));
        spoofedBlank.addAnnotation(metadataAnn, Map.of("id", "trusted"));
        spoofedBlank.addDeclaredAnnotation(scopeAnn, Map.of("id", ""));
        spoofedBlank.addAnnotation(scopeAnn, Map.of("id", ""));
        assertFallbackFails(visitor, spoofedBlank);

        MutableAnnotationMetadata spoofedMismatch = new MutableAnnotationMetadata();
        spoofedMismatch.addDeclaredAnnotation(metadataAnn, Map.of("id", "trusted"));
        spoofedMismatch.addAnnotation(metadataAnn, Map.of("id", "trusted"));
        spoofedMismatch.addDeclaredAnnotation(scopeAnn, Map.of("id", "other"));
        spoofedMismatch.addAnnotation(scopeAnn, Map.of("id", "other"));
        assertFallbackFails(visitor, spoofedMismatch);

        MutableAnnotationMetadata matching = new MutableAnnotationMetadata();
        matching.addDeclaredAnnotation(scopeAnn, Map.of("id", "orders"));
        matching.addAnnotation(scopeAnn, Map.of("id", "orders"));
        matching.addAnnotation(metadataAnn, Map.of("id", "orders"));
        List<String> matchingFailures = runVisitor(visitor, matching);
        assertTrue(matchingFailures.isEmpty(), "Expected no failures for matching scope metadata: " + matchingFailures);
    }

    private static void assertFallbackFails(
            SbobScopeValidationVisitor visitor,
            MutableAnnotationMetadata metadata) {
        List<String> failures = runVisitor(visitor, metadata);
        assertEquals(1, failures.size(), "Expected single failure diagnostic, got: " + failures);
        assertTrue(
                failures.getFirst().contains("@SbobScopeMetadata is internal"),
                "Unexpected diagnostic: " + failures.getFirst());
    }

    private static List<String> runVisitor(
            SbobScopeValidationVisitor visitor,
            MutableAnnotationMetadata metadata) {
        List<String> failures = new ArrayList<>();
        ClassElement declaringType = ClassElement.of("testpkg.StubBean");
        ClassElement voidType = ClassElement.of("void");
        MethodElement methodElement =
                MethodElement.of(declaringType, metadata, voidType, voidType, "work");
        visitor.visitMethod(methodElement, new RecordingVisitorContext(failures));
        return failures;
    }

    private static final class RecordingVisitorContext implements VisitorContext {
        private final List<String> failures;

        private RecordingVisitorContext(List<String> failures) {
            this.failures = failures;
        }

        @Override
        public Language getLanguage() {
            throw new UnsupportedOperationException("Unexpected getLanguage call");
        }

        @Override
        public ElementFactory<?, ?, ?, ?> getElementFactory() {
            throw new UnsupportedOperationException("Unexpected getElementFactory call");
        }

        @Override
        public ElementAnnotationMetadataFactory getElementAnnotationMetadataFactory() {
            throw new UnsupportedOperationException("Unexpected getElementAnnotationMetadataFactory call");
        }

        @Override
        public ExpressionCompilationContextFactory getExpressionCompilationContextFactory() {
            throw new UnsupportedOperationException("Unexpected getExpressionCompilationContextFactory call");
        }

        @Override
        public AbstractAnnotationMetadataBuilder<?, ?> getAnnotationMetadataBuilder() {
            throw new UnsupportedOperationException("Unexpected getAnnotationMetadataBuilder call");
        }

        @Override
        public void info(String message, Element element) {
            throw new UnsupportedOperationException("Unexpected info call");
        }

        @Override
        public void info(String message) {
            throw new UnsupportedOperationException("Unexpected info call");
        }

        @Override
        public void fail(String message, Element element) {
            failures.add(message);
        }

        @Override
        public void warn(String message, Element element) {
            throw new UnsupportedOperationException("Unexpected warn call");
        }

        @Override
        public Optional<GeneratedFile> visitMetaInfFile(String path, Element... originatingElements) {
            throw new UnsupportedOperationException("Unexpected visitMetaInfFile call");
        }

        @Override
        public Optional<GeneratedFile> visitGeneratedFile(String path) {
            throw new UnsupportedOperationException("Unexpected visitGeneratedFile call");
        }

        @Override
        public Optional<GeneratedFile> visitGeneratedFile(String path, Element... originatingElements) {
            throw new UnsupportedOperationException("Unexpected visitGeneratedFile call");
        }

        @Override
        public OutputStream visitClass(String classname, Element... originatingElements) throws IOException {
            throw new UnsupportedOperationException("Unexpected visitClass call");
        }

        @Override
        public void visitServiceDescriptor(String type, String classname) {
            throw new UnsupportedOperationException("Unexpected visitServiceDescriptor call");
        }

        @Override
        public void visitServiceDescriptor(String type, String classname, Element originatingElement) {
            throw new UnsupportedOperationException("Unexpected visitServiceDescriptor call");
        }

        @Override
        public void finish() {
            throw new UnsupportedOperationException("Unexpected finish call");
        }

        @Override
        public MutableConvertibleValues<Object> put(CharSequence key, Object value) {
            throw new UnsupportedOperationException("Unexpected put call");
        }

        @Override
        public MutableConvertibleValues<Object> remove(CharSequence key) {
            throw new UnsupportedOperationException("Unexpected remove call");
        }

        @Override
        public MutableConvertibleValues<Object> clear() {
            throw new UnsupportedOperationException("Unexpected clear call");
        }

        @Override
        public Set<String> names() {
            throw new UnsupportedOperationException("Unexpected names call");
        }

        @Override
        public Collection<Object> values() {
            throw new UnsupportedOperationException("Unexpected values call");
        }

        @Override
        public <T> Optional<T> get(CharSequence name, ArgumentConversionContext<T> conversionContext) {
            throw new UnsupportedOperationException("Unexpected get call");
        }

        @Override
        public ConversionService getConversionService() {
            throw new UnsupportedOperationException("Unexpected getConversionService call");
        }

        @Override
        public Iterator<Map.Entry<String, Object>> iterator() {
            throw new UnsupportedOperationException("Unexpected iterator call");
        }
    }

    @Singleton
    static class WhitespaceScopeTarget {
        @SbobScope(id = "   ")
        public String computeBlank(String input) {
            return input;
        }
    }

    private static SbobJvmProfile sampleProfile() {
        return sampleProfile(false);
    }

    private static SbobJvmProfile sampleProfile(boolean denyWrite) {
        String denied = JvmEffect.JVM_EFFECT_FS_READ.name();
        String absentEffects =
                denyWrite
                        ? "    - JVM_EFFECT_PROCESS_EXEC\n    - JVM_EFFECT_FS_WRITE_MUTATE"
                        : "    - JVM_EFFECT_PROCESS_EXEC";
        String yaml =
                """
                schemaVersion: "%s"
                runtimeKind: HOTSPOT_AOT
                subject:
                  jarName: test-micronaut.jar
                  unsealedArchiveSha256: %s
                  canonicalContentSha256: %s
                  entryClass: dev/mazewall/sbob/micronaut/SbobMicronautBridgeTest
                  analysisJdk:
                    version: "25"
                    os: linux
                    arch: amd64
                runtimeInvariants:
                  allowedPackagingLayouts:
                    - CLASSPATH_DIR
                  landlockTsyncPolicy: ALLOW_SECCOMP_FALLBACK_PRE_V8
                  profilePolicy: CONFIG_ONLY
                classUniverse:
                  loaderDigestSha256: %s
                  allowlistSha256: %s
                  proxyAllowlistSha256: %s
                jdkModules:
                  appJdkModules:
                    - java.base
                  jlinkModules:
                    - java.base
                processEffects:
                  required:
                    - %s
                  absentAndDenied:
                %s
                  steadyStatePostStartupDrop: []
                scopedEntrypoints:
                  - id: custom-enclave
                    triggerType: SBOB_SCOPE
                    executionModel: DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS
                    handlerEffects: []
                    envelopeEffects: []
                    deniedEffects:
                      - %s
                  - id: "%s"
                    triggerType: SBOB_SCOPE
                    executionModel: DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS
                    handlerEffects: []
                    envelopeEffects: []
                    deniedEffects:
                      - %s
                """
                        .formatted(
                                SbobJvmProfile.SCHEMA_VERSION,
                                ZERO_SHA256,
                                ZERO_SHA256,
                                ZERO_SHA256,
                                ZERO_SHA256,
                                ZERO_SHA256,
                                denied,
                                absentEffects,
                                denied,
                                DEFAULT_SIG_ID,
                                denied);
        return SbobJvmProfile.Companion.fromYaml(yaml);
    }

    static final class ExplicitContextHolder {
        static volatile SbobMicronautRuntimeContext current;
    }

    @Factory
    @Requires(property = "sbob.test.mode", value = "explicit")
    static class ExplicitContextFactory {
        @Singleton
        @Replaces(SbobMicronautRuntimeContext.class)
        SbobMicronautRuntimeContext runtimeContext() {
            return ExplicitContextHolder.current;
        }
    }

    @Singleton
    static class ScopedTarget {
        final AtomicInteger invocations = new AtomicInteger();

        @SbobScope(id = "custom-enclave")
        public String computeCustom(String input) {
            invocations.incrementAndGet();
            return "CUSTOM:" + input.toUpperCase(Locale.ROOT);
        }

        @SbobScope
        public String computeDefault(String input) {
            invocations.incrementAndGet();
            return "DEFAULT:" + input.toUpperCase(Locale.ROOT);
        }

        @SbobScope(id = "undeclared-enclave")
        public String computeUndeclared(String input) {
            invocations.incrementAndGet();
            return "UNDECLARED:" + input;
        }
    }
}
