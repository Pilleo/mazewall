// @ref: docs/architecture/portals.md

/** JPMS descriptor for the build-agnostic JSR-269 portal contract validator and Path A code generator. */
module dev.mazewall.portal.processor {
    requires transitive java.compiler;
    requires dev.mazewall.portal.runtime;

    exports dev.mazewall.portal.processor;
    exports dev.mazewall.portal.processor.internal to
            dev.mazewall.portal.codegen;

    provides javax.annotation.processing.Processor with
            dev.mazewall.portal.processor.PortalContractProcessor,
            dev.mazewall.portal.processor.PortalNativeEntrypointProcessor;
}
