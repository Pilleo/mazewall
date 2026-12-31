package dev.mazewall.portal;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import dev.mazewall.portal.wire.PortalCodec;
import dev.mazewall.portal.wire.PortalMethod;
import dev.mazewall.portal.wire.PortalRequestWriter;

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

        PortalRequestWriter writer = PortalRequestWriter.forReply();
        writer.writeBoolean(true);
        writer.writeByte((byte) -42);
        writer.writeShort((short) 12345);
        writer.writeInt(987654321);
        writer.writeLong(1234567890123456789L);
        writer.writeFloat(3.25f);
        writer.writeDouble(-42.5d);
        writer.writeChar('Z');
        PortalCodec.Reader reader = new PortalCodec.Reader(writer.toByteArray(), "java-codec-aliases");
        assertEquals(true, reader.readBoolean());
        assertEquals((byte) -42, reader.readByte());
        assertEquals((short) 12345, reader.readShort());
        assertEquals(987654321, reader.readInt());
        assertEquals(1234567890123456789L, reader.readLong());
        assertEquals(3.25f, reader.readFloat());
        assertEquals(-42.5d, reader.readDouble());
        assertEquals('Z', reader.readChar());
        reader.requireExhausted();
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
