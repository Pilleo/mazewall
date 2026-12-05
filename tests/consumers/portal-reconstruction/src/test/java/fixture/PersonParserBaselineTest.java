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
    void pinnedParserRejectsInvalidAge() {
        var parser = new PersonParserWorker();
        var failure = assertThrows(IOException.class, () -> parser.parse(PersonCases.invalidAge()));
        assertEquals(PersonCases.INVALID_AGE_FAILURE, failure.getClass().getName());
    }
}
