package fixture;

import io.micronaut.serde.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PersonParserBaselineTest {
    /** Constructor normalization is not idempotent: a second call changes the value. */
    record MarkedName(String name) {
        MarkedName {
            name = name.trim() + "!";
        }
    }

    @Test
    void pinnedParserSuppliesDefaultAndPreservesExplicitAge() throws IOException {
        var parser = new PersonParserWorker();
        for (var input : PersonCases.ACCEPTED) {
            assertEquals(input.expected(), parser.parse(input.body()));
        }
    }

    @Test
    void pinnedParserLeavesTheHostDisplayLabelUnset() throws IOException {
        var input = PersonCases.IGNORED_DISPLAY_LABEL;
        var bean = ObjectMapper.getDefault().readValue(input.body(), PersonParserWorker.Person.class);
        assertNull(bean.getDisplayLabel());
        assertEquals(input.expected(), new PersonParserWorker().parse(input.body()));
    }

    @Test
    void currentCodecFieldCopyPreservesNonIdempotentConstructorValues() throws IOException {
        var parsed = new PersonParserWorker().parse(PersonCases.ACCEPTED.get(1).body());
        var copied = new PersonParser.ParsedPerson(parsed.firstName(), parsed.lastName(), parsed.age());
        assertEquals(parsed, copied);
        var marked = new MarkedName(" Avery ");
        assertEquals("Avery!", marked.name());
        assertEquals("Avery!!", new MarkedName(marked.name()).name());
    }

    @Test
    void fieldCopyPreservesDefaultsImmutableCreatorsAndConstructorEffects() throws IOException {
        var omittedAge = new PersonParserWorker().parse(PersonCases.ACCEPTED.get(0).body());
        assertEquals(0, omittedAge.age());
        assertEquals(omittedAge, copyFields(omittedAge));

        var minted = SealedLabel.create(" kept ");
        assertEquals(1, SealedLabel.creations);
        assertEquals("kept", minted.value());
        assertEquals("kept", minted.value());
        assertEquals(1, SealedLabel.creations);
        assertEquals("kept", SealedLabel.create(minted.value()).value());
        assertEquals(2, SealedLabel.creations);

        var observed = new CountingName(" Ada ");
        assertEquals(1, CountingName.constructions);
        assertEquals("Ada", observed.name());
        assertEquals("Ada", observed.name());
        assertEquals(1, CountingName.constructions);
        assertEquals(2, new CountingName(observed.name()).constructions());
    }

    private static PersonParser.ParsedPerson copyFields(PersonParser.ParsedPerson parsed) {
        return new PersonParser.ParsedPerson(parsed.firstName(), parsed.lastName(), parsed.age());
    }

    /** Factory is the normalizing creator. Copying the field does not call it again. */
    record SealedLabel(String value) {
        static int creations;

        static SealedLabel create(String raw) {
            creations++;
            return new SealedLabel(raw.trim());
        }
    }

    /** Compact constructor has an observable effect. A second call is not equivalent. */
    record CountingName(String name) {
        static int constructions;

        CountingName {
            constructions++;
            name = name.trim();
        }

        int constructions() {
            return constructions;
        }
    }

    @Test
    void pinnedParserRejectsInvalidAge() {
        var parser = new PersonParserWorker();
        var failure = assertThrows(IOException.class, () -> parser.parse(PersonCases.invalidAge()));
        assertEquals(PersonCases.INVALID_AGE_FAILURE, failure.getClass().getName());
    }
}
