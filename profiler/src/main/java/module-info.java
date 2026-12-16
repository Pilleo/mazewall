module io.mazewall.profiler {
    requires transitive kotlin.stdlib;
    requires transitive io.mazewall.platform;
    requires transitive io.mazewall.enforcer;
    requires transitive kotlinx.serialization.core;
    requires transitive kotlinx.serialization.json;
    requires kotlinx.coroutines.core;
    requires static org.jetbrains.annotations;
    requires java.logging;
    requires java.management;
    requires jdk.management;

    exports io.mazewall.profiler.api;
    exports io.mazewall.profiler.tierE.daemon;
}
