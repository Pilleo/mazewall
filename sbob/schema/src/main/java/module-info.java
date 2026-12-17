module io.mazewall.sbob.schema {
    requires transitive kotlin.stdlib;
    requires transitive kotlinx.serialization.core;
    requires transitive kotlinx.serialization.json;
    requires org.snakeyaml.engine;

    exports io.mazewall.sbob.schema;
}
