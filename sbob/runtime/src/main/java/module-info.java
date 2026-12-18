module io.mazewall.sbob.runtime {
    requires transitive kotlin.stdlib;
    requires transitive io.mazewall.enforcer;
    requires transitive io.mazewall.sbob.core;
    requires transitive io.mazewall.sbob.schema;

    exports io.mazewall.sbob.runtime;
}
