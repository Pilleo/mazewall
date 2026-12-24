package io.mazewall.portal;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import io.mazewall.portal.wire.PortalCodec;
import io.mazewall.portal.wire.PortalMethod;
import io.mazewall.portal.wire.PortalRequestWriter;

class PortalJavaApiTest {

    @Test
    void boxedIdsManifestAndStaticFactoriesWorkFromJava() {
        PortalServiceId serviceId = new PortalServiceId("svc");
        PortalGrantRootId rootId = new PortalGrantRootId("root");
        PortalServiceManifest manifest = new PortalServiceManifest(
                serviceId,
                "com.example.Api",
                "com.example.Impl",
                "com.example.Disp",
                "schema-1",
                "group-1",
                PortalInstanceMode.STATELESS,
                "default",
                "worker.jar"
        );
        assertEquals(serviceId, manifest.getServiceId());
        assertEquals("root", rootId.getValue());
        assertEquals(PortalMethod.Echo.INSTANCE, PortalMethod.fromWire(1));
        assertNotNull(PortalRequestWriter.forReply());
        PortalCodec.INSTANCE.requireCapabilityCount(1, 1);
    }

    @SuppressWarnings("unused")
    private void verifyRuntimeAndBrokerBoxedOverloadsCompile(
            PortalRuntime runtime,
            ProcessBroker broker,
            PortalDenialReader denialReader,
            PortalDenialCursor cursor,
            PortalOperationCall<Object, Object, Object> call
    ) {
        runtime.get(Object.class, new PortalServiceId("svc"));
        runtime.prepare(Object.class, new PortalServiceId("svc"), call);
        broker.openReadOnly(new PortalGrantRootId("root"), "file.txt");
        denialReader.read(cursor);
    }
}
