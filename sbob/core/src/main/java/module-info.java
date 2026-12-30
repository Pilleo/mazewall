module io.mazewall.sbob.core {
    requires transitive kotlin.stdlib;
    requires transitive io.mazewall.sbob.annotations;
    requires transitive io.mazewall.sbob.schema;
    requires java.net.http;
    requires java.xml;
    requires kotlinx.serialization.core;
    requires transitive kotlinx.serialization.json;
    requires org.snakeyaml.engine;

    exports io.mazewall.sbob.core;
    exports io.mazewall.sbob.core.internal to io.mazewall.sbob.graalvm, io.mazewall.sbob.spring, io.mazewall.sbob.adapters, io.mazewall.sbob.runtime, io.mazewall.sbob.cli, io.mazewall.sbob.gradle;

    uses io.mazewall.sbob.core.SbobFrameworkAdapter;
    uses io.mazewall.sbob.core.OciLayerDecompressor;
}
