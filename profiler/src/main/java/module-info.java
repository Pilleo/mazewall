module io.mazewall.profiler {
    requires transitive kotlin.stdlib;
    requires transitive io.mazewall.platform;
    requires transitive io.mazewall.enforcer;
    requires transitive io.mazewall.sbob.schema;
    requires kotlinx.serialization.core;
    requires kotlinx.serialization.json;
    requires static org.jetbrains.annotations;
    requires java.logging;
    requires java.management;

    exports io.mazewall.profiler.api;
    exports io.mazewall.profiler.internal.decoder to io.mazewall.testing;
}
