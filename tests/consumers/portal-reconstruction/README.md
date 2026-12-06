# Portal reconstruction fixture

Run this standalone build on Linux with JDK 25. Stage the local publications
from the repository root, then run the fixture against that repository.

```sh
./gradlew --no-configuration-cache --init-script tests/consumers/stage.init.gradle \
  -PconsumerVersion=0.1.0-SNAPSHOT \
  -PconsumerRepository="$PWD/build/portal-reconstruction-repository" \
  :platform:publishAllPublicationsToConsumerBaselineRepository \
  :enforcer:publishAllPublicationsToConsumerBaselineRepository \
  :portals:runtime:publishAllPublicationsToConsumerBaselineRepository \
  :portals:worker:publishAllPublicationsToConsumerBaselineRepository \
  :portals:codegen:publishAllPublicationsToConsumerBaselineRepository

./gradlew -p tests/consumers/portal-reconstruction check
```

The current codec copies parsed fields into `ParsedPerson`. That copy preserves
values. Calling a non-idempotent constructor again does not. `PersonParserBaselineTest`
covers `MarkedName`, an omitted default age, a factory-only creator, and a
constructor that counts calls. A second constructor call is not equivalent.
Hostile-reply checks stay with their existing owner.

The same `Person` cases run with Micronaut Serde 2.15.1 directly and through
the generated Portal client and packaged worker. The fixture uses a local bean
matching the three properties of the [pinned corpus case](../../../docs/internals/reviews/2026-12-03-portal-micronaut-json-corpus.md).
The tests compare omitted age, explicit age, and the parser error type.
The packaged host has neither the Serde mapper nor the guest implementation
on its classpath. The worker starts under the required baseline, receives a
bounded body, returns copied field values, and reports invalid age as a
completed remote failure. The check also exercises pre-dispatch rejection of
oversized input, reuse after parser rejection, and worker exit after close.

The display-label case supplies a value for an explicitly ignored property.
The direct test verifies the property remains unset during decoding.
The packaged host computes its own label from the returned names. The label
is presentation data and conveys no authorization.

The worker checks for the pinned Serde Jackson mapper at startup. The
serializer rejects undeclared fields, including a supplied access level.
The packaged host checks that the same parser result grants review access only
with trusted host authorization. A separate compiler test runs the pinned
Serde annotation processor against an ordinary record and an unsupported
object-identity annotation.

Separate JVM tests cover trailing reply bytes and oversized collection counts.
This fixture exercises an explicit Portal method. HTTP reader selection and
other corpus shapes remain separate backlog work. The build stays outside the
repository's standard Gradle task graph.
