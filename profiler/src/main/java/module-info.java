module io.mazewall.profiler {
    requires transitive kotlin.stdlib;
    requires transitive io.mazewall.platform;
    requires transitive io.mazewall.enforcer;
    requires transitive io.mazewall.sbob.schema;
    requires transitive kotlinx.serialization.core;
    requires transitive kotlinx.serialization.json;
    requires static jdk.jfr;
    requires static kotlinx.coroutines.core;
    requires static org.jetbrains.annotations;
    requires java.logging;
    requires java.management;

    exports io.mazewall.profiler.api;
}
