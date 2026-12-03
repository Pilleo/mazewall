package fixture;

import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
    void pinnedParserRejectsInvalidAge() {
        var parser = new PersonParserWorker();
        var failure = assertThrows(IOException.class, () -> parser.parse(PersonCases.invalidAge()));
        assertEquals(PersonCases.INVALID_AGE_FAILURE, failure.getClass().getName());
    }
}
