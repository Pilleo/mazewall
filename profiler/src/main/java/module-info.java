module dev.mazewall.profiler {
    requires transitive kotlin.stdlib;
    requires transitive dev.mazewall.platform;
    requires transitive dev.mazewall.enforcer;
    requires transitive dev.mazewall.sbob.schema;
    requires kotlinx.serialization.core;
    requires kotlinx.serialization.json;
    requires static org.jetbrains.annotations;
    requires java.logging;
    requires java.management;

    exports dev.mazewall.profiler.api;
    exports dev.mazewall.profiler.internal.decoder to dev.mazewall.kernelhound;
}
