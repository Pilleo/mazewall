# Portal reconstruction fixture

Run this standalone Gradle build on JDK 25 from the repository root.

```sh
./gradlew :portals:runtime:jar :platform:jar :enforcer:jar
./gradlew -p tests/consumers/portal-reconstruction test
```

The fixture runs the pinned Micronaut Serde mapper against a finite JSON record
and checks its observable values. The same test transfers those values through
a handwritten reconstruction function using Portal's current codec primitives.
Separate tests check that invalid JSON field values, trailing reply bytes and
oversized collection counts do not invoke the record constructor.

The layout in this fixture is local to the test. The Portal generator, HTTP
reader selection, parser defaults for the upstream `Person` bean and confined
worker startup require their own tests. The standalone build is intentionally
excluded from the repository's standard Gradle task graph.
