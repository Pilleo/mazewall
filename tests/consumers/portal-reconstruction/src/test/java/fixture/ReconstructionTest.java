package fixture;

import io.micronaut.context.ApplicationContext;
import io.micronaut.json.JsonMapper;
import io.micronaut.serde.annotation.Serdeable;
import dev.mazewall.portal.wire.PortalCodec;
import dev.mazewall.portal.PortalMalformedPayloadException;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ReconstructionTest {
    @Serdeable
    public record Person(String firstName, String lastName, int age) {
        private static final AtomicInteger constructions = new AtomicInteger();

        public Person {
            constructions.incrementAndGet();
        }
    }

    @Test
    void configuredParserAndValueTransferAgree() throws IOException {
        try (ApplicationContext context = ApplicationContext.run()) {
            JsonMapper mapper = context.getBean(JsonMapper.class);
            Person parsed = mapper.readValue(
                "{\"firstName\":\"Avery\",\"lastName\":\"Ng\",\"age\":37}",
                Person.class
            );
            assertEquals(new Person("Avery", "Ng", 37), parsed);
            assertEquals(parsed, validate(encode(parsed)).get());
        }
    }

    @Test
    void configuredParserRejectsInvalidAge() {
        try (ApplicationContext context = ApplicationContext.run()) {
            JsonMapper mapper = context.getBean(JsonMapper.class);
            int constructions = Person.constructions.get();
            assertThrows(IOException.class, () -> mapper.readValue(
                "{\"firstName\":\"Avery\",\"lastName\":\"Ng\",\"age\":\"unknown\"}",
                Person.class
            ));
            assertEquals(constructions, Person.constructions.get());
        }
    }

    @Test
    void oversizedCollectionRejectsWithoutMaterializingElements() {
        byte[] payload = PortalCodec.INSTANCE.encodeInt(PortalCodec.MAX_COLLECTION_ELEMENTS + 1);
        int constructions = Person.constructions.get();
        var reader = new PortalCodec.Reader(payload, "Person list reply");
        assertThrows(PortalMalformedPayloadException.class, reader::collectionCount);
        assertEquals(constructions, Person.constructions.get());
    }

    @Test
    void trailingBytesRejectBeforeMaterialization() {
        byte[] payload = PortalCodec.INSTANCE.concat(List.of(
            encode(new Person("Avery", "Ng", 37)),
            new byte[] {0}
        ));
        int constructions = Person.constructions.get();
        assertThrows(PortalMalformedPayloadException.class, () -> validate(payload));
        assertEquals(constructions, Person.constructions.get());
    }

    private static byte[] encode(Person person) {
        PortalCodec codec = PortalCodec.INSTANCE;
        return codec.concat(List.of(
            codec.encodeString(person.firstName()),
            codec.encodeString(person.lastName()),
            codec.encodeString(Integer.toString(person.age()))
        ));
    }

    private static Supplier<Person> validate(byte[] bytes) {
        var reader = new PortalCodec.Reader(bytes, "Person reply");
        String firstName = reader.string();
        String lastName = reader.string();
        int age = Integer.parseInt(reader.string());
        reader.requireExhausted();
        return () -> new Person(firstName, lastName, age);
    }
}
