module dev.mazewall.kernelhound.sbob {
    requires transitive kotlin.stdlib;
    requires transitive dev.mazewall.kernelhound;
    requires transitive dev.mazewall.sbob.core;
    requires transitive dev.mazewall.sbob.schema;
    requires dev.mazewall.platform;
    requires dev.mazewall.enforcer;
    requires static org.jetbrains.annotations;

    exports dev.mazewall.kernelhound.sbob.api;
}
