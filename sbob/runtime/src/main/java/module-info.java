module dev.mazewall.sbob.runtime {
    requires transitive kotlin.stdlib;
    requires transitive dev.mazewall.enforcer;
    requires transitive dev.mazewall.sbob.core;
    requires transitive dev.mazewall.sbob.schema;

    exports dev.mazewall.sbob.runtime;
}
