package fixture;

import java.io.IOException;

public interface PersonParser {
    ParsedPerson parse(byte[] body) throws IOException;

    record ParsedPerson(String firstName, String lastName, int age) {}
}
