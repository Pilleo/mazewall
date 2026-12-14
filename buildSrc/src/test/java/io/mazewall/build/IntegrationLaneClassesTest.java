package io.mazewall.build;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import org.gradle.api.GradleException;

/** Verifies fail-closed per-lane class slicing for compiled test directories. */
final class IntegrationLaneClassesTest {
    private IntegrationLaneClassesTest() {}

    static void verify() throws Exception {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("System Java compiler is required for IntegrationLaneClassesTest");
        }
        Path root = Files.createTempDirectory("integration-lane-slice-");
        Path src = Files.createDirectories(root.resolve("src"));
        Path supportSrc = Files.createDirectories(root.resolve("support-src"));
        Path classes = Files.createDirectories(root.resolve("classes"));
        Path supportClasses = Files.createDirectories(root.resolve("support-classes"));

        writeAnnotationsAndHelpers(src);
        writeTestFixtures(src);
        writeSupportFixtures(supportSrc);

        compileAll(compiler, src, classes);
        compileAll(compiler, supportSrc, supportClasses, classes);

        // Non-class resources + META-INF/*.kotlin_module handling
        Files.createDirectories(classes.resolve("META-INF/services"));
        Files.writeString(classes.resolve("META-INF/enforcer.kotlin_module"), "module-bytes");
        Files.writeString(classes.resolve("META-INF/services/pkg.Service"), "pkg.Helper");
        Files.createDirectories(supportClasses.resolve("META-INF"));
        Files.writeString(supportClasses.resolve("META-INF/enforcer_test.kotlin_module"), "unit-module-bytes");
        Files.writeString(supportClasses.resolve("fixture-config.txt"), "support-resource");

        List<String> confined = List.of("pkg.ConfinedTest");

        // 1. BASELINE: drops class-fresh, method-fresh, abstract/interface inherited fresh, and confined; keeps plain, mixed, helpers, nested
        Path baseOut = root.resolve("out-baseline");
        IntegrationLaneClassesTask.slice(
            List.of(classes.toFile()), List.of(supportClasses.toFile()),
            "BASELINE", confined, baseOut.resolve("lane"), baseOut.resolve("support"));
        assertPresent(baseOut.resolve("lane"), "pkg/PlainTest.class", "pkg/MixedTest.class",
            "pkg/NestedHostTest.class", "pkg/NestedHostTest$Inner.class", "pkg/NestedHostTest$FreshNested.class",
            "pkg/Helper.class", "pkg/AbstractFreshBase.class", "pkg/FreshInterface.class",
            "pkg/PlainTest$ReferencedFresh.class", "pkg/ReferencedFreshTarget.class",
            "META-INF/services/pkg.Service");
        assertAbsent(baseOut.resolve("lane"),
            "pkg/ClassFreshTest.class", "pkg/MethodOnlyFreshTest.class",
            "pkg/InheritedBaseFreshTest.class", "pkg/InheritedInterfaceFreshTest.class",
            "pkg/PureNestedFreshTest.class", "pkg/PureNestedFreshTest$Child.class",
            "pkg/ConfinedTest.class", "META-INF/enforcer.kotlin_module");
        // Oops: NestedHostTest$FreshNested is nested under NestedHostTest; Mixed/NestedHost keeps enclosing root.
        // Verify ReferencedFreshTarget (referenced via descriptor + string literal from PlainTest$ReferencedFresh) WAS rescued!
        assertPresent(baseOut.resolve("support"), "sup/SupportHelper.class", "sup/AbstractSupportBase.class", "fixture-config.txt");
        assertAbsent(baseOut.resolve("support"), "sup/UnitRootTest.class", "sup/UnitRootTest$InnerUnit.class", "META-INF/enforcer_test.kotlin_module");

        // 2. ALL: keeps confined, drops pure-fresh
        Path allOut = root.resolve("out-all");
        IntegrationLaneClassesTask.slice(
            List.of(classes.toFile()), List.of(supportClasses.toFile()),
            "ALL", confined, allOut.resolve("lane"), allOut.resolve("support"));
        assertPresent(allOut.resolve("lane"), "pkg/PlainTest.class", "pkg/MixedTest.class", "pkg/ConfinedTest.class", "pkg/Helper.class");
        assertAbsent(allOut.resolve("lane"), "pkg/ClassFreshTest.class", "pkg/MethodOnlyFreshTest.class");

        // 3. FRESH_JVM: keeps class/method/inherited/mixed + helpers + rescued string/descriptor refs; drops pure plain + confined
        Path freshOut = root.resolve("out-fresh");
        IntegrationLaneClassesTask.slice(
            List.of(classes.toFile()), List.of(supportClasses.toFile()),
            "FRESH_JVM", confined, freshOut.resolve("lane"), freshOut.resolve("support"));
        assertPresent(freshOut.resolve("lane"),
            "pkg/ClassFreshTest.class", "pkg/MethodOnlyFreshTest.class", "pkg/MixedTest.class",
            "pkg/InheritedBaseFreshTest.class", "pkg/InheritedInterfaceFreshTest.class",
            "pkg/NestedHostTest.class", "pkg/NestedHostTest$FreshNested.class",
            "pkg/Helper.class", "pkg/AbstractFreshBase.class");
        assertAbsent(freshOut.resolve("lane"), "pkg/PlainTest.class", "pkg/ConfinedTest.class");

        // 4. CONFINED: keeps only ConfinedTest + helpers + referenced classes; drops all other integration test roots
        Path confinedOut = root.resolve("out-confined");
        IntegrationLaneClassesTask.slice(
            List.of(classes.toFile()), List.of(supportClasses.toFile()),
            "CONFINED", confined, confinedOut.resolve("lane"), confinedOut.resolve("support"));
        assertPresent(confinedOut.resolve("lane"), "pkg/ConfinedTest.class", "pkg/Helper.class");
        assertAbsent(confinedOut.resolve("lane"), "pkg/PlainTest.class", "pkg/ClassFreshTest.class", "pkg/MixedTest.class");

        // 5. Dotted string rescue: ConfinedRefTest mentions "pkg.PlainTest" in constant pool -> pulls PlainTest back into CONFINED
        Path refClasses = Files.createDirectories(root.resolve("ref-classes"));
        Path refSrc = Files.createDirectories(root.resolve("ref-src"));
        Files.createDirectories(refSrc.resolve("pkg"));
        Files.writeString(refSrc.resolve("pkg/ConfinedStringRefTest.java"), """
            package pkg;
            import org.junit.jupiter.api.Test;
            public class ConfinedStringRefTest {
                public String target() { return "pkg.PlainTest"; }
                @Test void run() {}
            }
            """);
        compileAll(compiler, refSrc, refClasses, classes);
        Path refOut = root.resolve("out-confined-ref");
        IntegrationLaneClassesTask.slice(
            List.of(classes.toFile(), refClasses.toFile()), List.of(supportClasses.toFile()),
            "CONFINED", List.of("pkg.ConfinedStringRefTest"), refOut.resolve("lane"), refOut.resolve("support"));
        assertPresent(refOut.resolve("lane"), "pkg/ConfinedStringRefTest.class", "pkg/PlainTest.class");

        // 6. Fail-closed empty lane & missing confined class
        expectGradleException(() -> IntegrationLaneClassesTask.slice(
            List.of(classes.toFile()), List.of(supportClasses.toFile()),
            "CONFINED", List.of("pkg.DoesNotExistTest"), root.resolve("out-err1/lane"), root.resolve("out-err1/support")));
        Path onlyFreshClasses = Files.createDirectories(root.resolve("only-fresh-classes"));
        Path onlyFreshSrc = Files.createDirectories(root.resolve("only-fresh-src"));
        Files.createDirectories(onlyFreshSrc.resolve("pkg"));
        Files.writeString(onlyFreshSrc.resolve("pkg/OnlyFreshTest.java"), """
            package pkg;
            import io.mazewall.enforcer.api.NeedsFreshJvm;
            import org.junit.jupiter.api.Test;
            @NeedsFreshJvm
            public class OnlyFreshTest { @Test void f() {} }
            """);
        compileAll(compiler, onlyFreshSrc, onlyFreshClasses, classes);
        expectGradleException(() -> IntegrationLaneClassesTask.slice(
            List.of(onlyFreshClasses.toFile()), List.of(),
            "BASELINE", List.of(), root.resolve("out-err2/lane"), root.resolve("out-err2/support")));

        // 7. Clean Sync semantics: deleting a helper from input removes stale output class
        Path staleCheckOut = root.resolve("out-sync");
        Files.createDirectories(staleCheckOut.resolve("lane/pkg"));
        Files.writeString(staleCheckOut.resolve("lane/pkg/StaleDeletedHelper.class"), "stale");
        IntegrationLaneClassesTask.slice(
            List.of(classes.toFile()), List.of(supportClasses.toFile()),
            "BASELINE", confined, staleCheckOut.resolve("lane"), staleCheckOut.resolve("support"));
        assertAbsent(staleCheckOut.resolve("lane"), "pkg/StaleDeletedHelper.class");

        System.out.println("INTEGRATION_LANE_CLASSES_OK all 8 slicing, rescue, sync and fail-closed checks passed");
    }

    private static void writeAnnotationsAndHelpers(Path src) throws IOException {
        Files.createDirectories(src.resolve("org/junit/jupiter/api"));
        Files.createDirectories(src.resolve("io/mazewall/enforcer/api"));
        Files.createDirectories(src.resolve("pkg"));
        Files.writeString(src.resolve("org/junit/jupiter/api/Test.java"), """
            package org.junit.jupiter.api;
            import java.lang.annotation.Retention;
            import java.lang.annotation.RetentionPolicy;
            @Retention(RetentionPolicy.RUNTIME)
            public @interface Test {}
            """);
        Files.writeString(src.resolve("org/junit/jupiter/api/Nested.java"), """
            package org.junit.jupiter.api;
            import java.lang.annotation.Retention;
            import java.lang.annotation.RetentionPolicy;
            @Retention(RetentionPolicy.RUNTIME)
            public @interface Nested {}
            """);
        Files.writeString(src.resolve("io/mazewall/enforcer/api/NeedsFreshJvm.java"), """
            package io.mazewall.enforcer.api;
            import java.lang.annotation.Retention;
            import java.lang.annotation.RetentionPolicy;
            @Retention(RetentionPolicy.RUNTIME)
            public @interface NeedsFreshJvm {}
            """);
        Files.writeString(src.resolve("pkg/Helper.java"), """
            package pkg;
            public class Helper { public static int value() { return 42; } }
            """);
    }

    private static void writeTestFixtures(Path src) throws IOException {
        Files.writeString(src.resolve("pkg/ReferencedFreshTarget.java"), """
            package pkg;
            import io.mazewall.enforcer.api.NeedsFreshJvm;
            import org.junit.jupiter.api.Test;
            @NeedsFreshJvm
            public class ReferencedFreshTarget {
                public static void helperMethod() {}
                @Test void f() {}
            }
            """);
        Files.writeString(src.resolve("pkg/PlainTest.java"), """
            package pkg;
            import org.junit.jupiter.api.Test;
            public class PlainTest {
                public static class ReferencedFresh {
                    private ReferencedFreshTarget fieldRef;
                }
                @Test void ok() { Helper.value(); ReferencedFreshTarget.helperMethod(); }
            }
            """);
        Files.writeString(src.resolve("pkg/ClassFreshTest.java"), """
            package pkg;
            import io.mazewall.enforcer.api.NeedsFreshJvm;
            import org.junit.jupiter.api.Test;
            @NeedsFreshJvm
            public class ClassFreshTest { @Test void fresh() {} }
            """);
        Files.writeString(src.resolve("pkg/MethodOnlyFreshTest.java"), """
            package pkg;
            import io.mazewall.enforcer.api.NeedsFreshJvm;
            import org.junit.jupiter.api.Test;
            public class MethodOnlyFreshTest {
                @NeedsFreshJvm @Test void freshOnly() {}
            }
            """);
        Files.writeString(src.resolve("pkg/MixedTest.java"), """
            package pkg;
            import io.mazewall.enforcer.api.NeedsFreshJvm;
            import org.junit.jupiter.api.Test;
            public class MixedTest {
                @Test void plain() {}
                @NeedsFreshJvm @Test void fresh() {}
            }
            """);
        Files.writeString(src.resolve("pkg/AbstractFreshBase.java"), """
            package pkg;
            import io.mazewall.enforcer.api.NeedsFreshJvm;
            import org.junit.jupiter.api.Test;
            @NeedsFreshJvm
            public abstract class AbstractFreshBase { @Test public void baseTest() {} }
            """);
        Files.writeString(src.resolve("pkg/InheritedBaseFreshTest.java"), """
            package pkg;
            public class InheritedBaseFreshTest extends AbstractFreshBase {}
            """);
        Files.writeString(src.resolve("pkg/FreshInterface.java"), """
            package pkg;
            import io.mazewall.enforcer.api.NeedsFreshJvm;
            import org.junit.jupiter.api.Test;
            @NeedsFreshJvm
            public interface FreshInterface { @Test default void ifaceTest() {} }
            """);
        Files.writeString(src.resolve("pkg/InheritedInterfaceFreshTest.java"), """
            package pkg;
            public class InheritedInterfaceFreshTest implements FreshInterface {}
            """);
        Files.writeString(src.resolve("pkg/NestedHostTest.java"), """
            package pkg;
            import io.mazewall.enforcer.api.NeedsFreshJvm;
            import org.junit.jupiter.api.Nested;
            import org.junit.jupiter.api.Test;
            public class NestedHostTest {
                @Nested public class Inner { @Test void innerPlain() {} }
                @Nested public class FreshNested { @NeedsFreshJvm @Test void innerFresh() {} }
            }
            """);
        Files.writeString(src.resolve("pkg/PureNestedFreshTest.java"), """
            package pkg;
            import io.mazewall.enforcer.api.NeedsFreshJvm;
            import org.junit.jupiter.api.Nested;
            import org.junit.jupiter.api.Test;
            @NeedsFreshJvm
            public class PureNestedFreshTest {
                @Nested public class Child { @Test void childTest() {} }
            }
            """);
        Files.writeString(src.resolve("pkg/ConfinedTest.java"), """
            package pkg;
            import org.junit.jupiter.api.Test;
            public class ConfinedTest { @Test void confined() {} }
            """);
    }

    private static void writeSupportFixtures(Path supportSrc) throws IOException {
        Files.createDirectories(supportSrc.resolve("sup"));
        Files.writeString(supportSrc.resolve("sup/SupportHelper.java"), """
            package sup;
            public class SupportHelper { public static String name() { return "helper"; } }
            """);
        Files.writeString(supportSrc.resolve("sup/AbstractSupportBase.java"), """
            package sup;
            import org.junit.jupiter.api.Test;
            public abstract class AbstractSupportBase { @Test public void inherited() {} }
            """);
        Files.writeString(supportSrc.resolve("sup/UnitRootTest.java"), """
            package sup;
            import org.junit.jupiter.api.Nested;
            import org.junit.jupiter.api.Test;
            public class UnitRootTest {
                @Nested public class InnerUnit { @Test void nestedUnit() {} }
                @Test void unit() { SupportHelper.name(); }
            }
            """);
    }

    private static void compileAll(JavaCompiler compiler, Path sourceRoot, Path out, Path... extraCp) throws IOException {
        List<File> sources;
        try (var walk = Files.walk(sourceRoot)) {
            sources = walk.filter(path -> path.toString().endsWith(".java")).map(Path::toFile).sorted().toList();
        }
        StringBuilder cp = new StringBuilder(out.toString());
        for (Path p : extraCp) {
            cp.append(File.pathSeparator).append(p);
        }
        var args = new java.util.ArrayList<String>();
        args.add("--release");
        args.add("22");
        args.add("-cp");
        args.add(cp.toString());
        args.add("-d");
        args.add(out.toString());
        sources.forEach(file -> args.add(file.getAbsolutePath()));
        int exit = compiler.run(null, null, null, args.toArray(String[]::new));
        if (exit != 0) {
            throw new AssertionError("javac failed on fixture sources in " + sourceRoot);
        }
    }

    private static void assertPresent(Path dir, String... relPaths) {
        for (String rel : relPaths) {
            if (!Files.exists(dir.resolve(rel))) {
                throw new AssertionError("Expected sliced entry to exist: " + dir + "/" + rel);
            }
        }
    }

    private static void assertAbsent(Path dir, String... relPaths) {
        for (String rel : relPaths) {
            if (Files.exists(dir.resolve(rel))) {
                throw new AssertionError("Expected sliced entry to be excluded: " + dir + "/" + rel);
            }
        }
    }

    @FunctionalInterface
    private interface IoAction {
        void run() throws IOException;
    }

    private static void expectGradleException(IoAction action) throws IOException {
        try {
            action.run();
        } catch (GradleException expected) {
            return;
        }
        throw new AssertionError("Expected GradleException");
    }
}
