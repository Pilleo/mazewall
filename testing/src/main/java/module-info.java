module io.mazewall.testing {
    requires transitive kotlin.stdlib;
    requires transitive io.mazewall.platform;
    requires transitive io.mazewall.enforcer;
    requires transitive io.mazewall.profiler;
    requires transitive io.mazewall.sbob.core;
    requires static jdk.jfr;
    requires static kotlinx.coroutines.core;
    requires static org.jetbrains.annotations;
    requires static org.junit.platform.launcher;
    requires static io.mazewall.portal.runtime;
    requires static io.mazewall.portal.testing;
    requires java.logging;
    requires java.management;

    exports io.mazewall.testing.api;
}
