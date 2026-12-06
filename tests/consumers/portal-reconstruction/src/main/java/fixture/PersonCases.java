package fixture;

import java.nio.charset.StandardCharsets;
import java.util.List;

final class PersonCases {
    static final String INVALID_AGE_FAILURE = "io.micronaut.serde.exceptions.InvalidPropertyFormatException";

    record Accepted(String json, PersonParser.ParsedPerson expected) {
        byte[] body() {
            return utf8(json);
        }
    }

    static final List<Accepted> ACCEPTED = List.of(
        new Accepted("""
            {"firstName":"Avery","lastName":"Ng"}
            """, new PersonParser.ParsedPerson("Avery", "Ng", 0)),
        new Accepted("""
            {"firstName":"Avery","lastName":"Ng","age":37}
            """, new PersonParser.ParsedPerson("Avery", "Ng", 37))
    );

    static final Accepted IGNORED_DISPLAY_LABEL = new Accepted("""
        {"firstName":"Avery","lastName":"Ng","age":37,"displayLabel":"Unreviewed label"}
        """, new PersonParser.ParsedPerson("Avery", "Ng", 37));

    static byte[] invalidAge() {
        return utf8("""
            {"firstName":"Avery","lastName":"Ng","age":"unknown"}
            """);
    }

    static byte[] undeclaredAccess() {
        return utf8("""
            {"firstName":"Avery","lastName":"Ng","age":37,"accessLevel":"REVIEWER"}
            """);
    }

    private static byte[] utf8(String json) {
        return json.getBytes(StandardCharsets.UTF_8);
    }

    private PersonCases() {}
}
