package fixture;

import io.micronaut.serde.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PersonParserBaselineTest {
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
    void pinnedParserRejectsInvalidAge() {
        var parser = new PersonParserWorker();
        var failure = assertThrows(IOException.class, () -> parser.parse(PersonCases.invalidAge()));
        assertEquals(PersonCases.INVALID_AGE_FAILURE, failure.getClass().getName());
    }
}
