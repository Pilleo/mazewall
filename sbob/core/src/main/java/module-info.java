module dev.mazewall.sbob.core {
    requires transitive kotlin.stdlib;
    requires transitive dev.mazewall.sbob.annotations;
    requires transitive dev.mazewall.sbob.schema;
    requires java.net.http;
    requires java.xml;
    requires kotlinx.serialization.core;
    requires transitive kotlinx.serialization.json;
    requires org.snakeyaml.engine;

    exports dev.mazewall.sbob.core;
    exports dev.mazewall.sbob.core.internal to dev.mazewall.sbob.graalvm, dev.mazewall.sbob.spring, dev.mazewall.sbob.adapters, dev.mazewall.sbob.runtime, dev.mazewall.sbob.cli, dev.mazewall.sbob.gradle;

    uses dev.mazewall.sbob.core.SbobFrameworkAdapter;
    uses dev.mazewall.sbob.core.SbobResilienceAdapter;
    uses dev.mazewall.sbob.core.OciLayerDecompressor;
}
