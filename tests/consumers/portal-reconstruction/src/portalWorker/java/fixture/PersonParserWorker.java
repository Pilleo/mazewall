package fixture;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import io.micronaut.serde.ObjectMapper;
import io.micronaut.serde.jackson.JacksonJsonMapper;
import io.micronaut.serde.annotation.Serdeable;

import java.io.IOException;

public final class PersonParserWorker implements PersonParser {
    private final ObjectMapper mapper;

    public PersonParserWorker() {
        var selected = ObjectMapper.getDefault();
        if (!(selected instanceof JacksonJsonMapper)) {
            throw new IllegalStateException("The person parser requires Micronaut Serde Jackson");
        }
        mapper = selected;
    }

    @Override
    public ParsedPerson parse(byte[] body) throws IOException {
        var person = mapper.readValue(body, Person.class);
        return new ParsedPerson(person.getFirstName(), person.getLastName(), person.getAge());
    }

    @Serdeable.Deserializable
    @JsonIgnoreProperties(ignoreUnknown = false)
    public static final class Person {
        private String firstName;
        private String lastName;
        private int age;
        private String displayLabel;

        public String getFirstName() {
            return firstName;
        }

        public void setFirstName(String firstName) {
            this.firstName = firstName;
        }

        public String getLastName() {
            return lastName;
        }

        public void setLastName(String lastName) {
            this.lastName = lastName;
        }

        @JsonIgnore
        public String getDisplayLabel() {
            return displayLabel;
        }

        public void setDisplayLabel(String displayLabel) {
            this.displayLabel = displayLabel;
        }

        public int getAge() {
            return age;
        }

        public void setAge(int age) {
            this.age = age;
        }
    }
}
