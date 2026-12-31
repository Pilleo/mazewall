module dev.mazewall.testing {
    requires transitive kotlin.stdlib;
    requires transitive dev.mazewall.platform;
    requires transitive dev.mazewall.enforcer;
    requires transitive dev.mazewall.profiler;
    requires transitive dev.mazewall.sbob.core;
    requires static jdk.jfr;
    requires static kotlinx.coroutines.core;
    requires static org.jetbrains.annotations;
    requires static org.junit.platform.launcher;
    requires static dev.mazewall.portal.runtime;
    requires static dev.mazewall.portal.testing;
    requires java.logging;
    requires java.management;

    exports dev.mazewall.testing.api;
}
