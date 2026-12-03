# Pinned Micronaut JSON body corpus

The corpus uses two separate embedded-server applications from Micronaut Core
**4.9.8**. Each application is selected by the `spec.name` in its upstream test.
The eventual Serde candidate remains **2.15.1**, as pinned in the
[reuse review](2026-12-03-portal-micronaut-reuse.md). The upstream HTTP tests
establish the request shape. They do not qualify the Portal path or substitute
for testing the selected Serde configuration.

- **Person application.** `PersonControllerSpec` enables `PersonController`.
  Its test client posts one finite JSON object to each of four routes.
  [Controller](https://github.com/micronaut-projects/micronaut-core/blob/v4.9.8/test-suite/src/test/java/io/micronaut/docs/server/json/PersonController.java) ·
  [Application test](https://github.com/micronaut-projects/micronaut-core/blob/v4.9.8/test-suite/src/test/java/io/micronaut/docs/server/json/PersonControllerSpec.java)
- **Point application.** `PointControllerTest` enables `PointController`.
  Its JSON test binds the body to two method arguments. Its sibling route
  consumes form data.
  [Controller](https://github.com/micronaut-projects/micronaut-core/blob/v4.9.8/test-suite/src/test/java/io/micronaut/docs/server/binding/PointController.java) ·
  [Application test](https://github.com/micronaut-projects/micronaut-core/blob/v4.9.8/test-suite/src/test/java/io/micronaut/docs/server/binding/PointControllerTest.java)

## Finite JSON inventory

All five rows consume `application/json`. The classifications describe the
work required for the proposed finite, direct `@Body` pilot.

| Route | Resolved input | Classification | Reason |
|---|---|---|---|
| `POST /people` | `Person` | Adapter needed | Candidate for direct reader interception. The mutable bean's constructor, setters and absent-age default need a qualified receiver projection. |
| `POST /people/saveFuture` | `CompletableFuture<Person>` | Unknown | The future wrapper needs a verified reader, cancellation and ownership contract. |
| `POST /people/saveReactive` | `Publisher<Person>` | Unsupported | The test sends finite JSON, so the route stays in the inventory. The pilot excludes reactive body consumption. |
| `POST /people/saveWithArgs` | `String firstName`, `String lastName`, `Optional<Integer> age` | Adapter needed | The effective parser inputs are individually bound arguments. |
| `POST /point/no-body-json` | `Integer x`, `Integer y` | Adapter needed | The controller returns a `Point`. Its body binding uses two scalar arguments. |

[Person DTO](https://github.com/micronaut-projects/micronaut-core/blob/v4.9.8/test-suite/src/test/java/io/micronaut/docs/server/json/Person.java)

GET routes and the Point form route sit outside the finite JSON inventory.
Streaming or multipart uploads and direct `JsonMapper` calls also sit outside it.

## Interception checks for the pilot

The selected controllers and test setup declare no route-specific body filters
or custom body readers. The live registry and filter order remain to be verified
at startup. Include matching filters using `FilterBodyParser`, routes with
replacement readers, and the framework's Netty JSON reader in that check.
An earlier parser or conflicting reader makes the route ineligible until that
path is qualified.
[Pinned filter API](https://docs.micronaut.io/4.9.8/api/io/micronaut/http/server/filter/FilterBodyParser.html)

Use only `POST /people` as the first pilot candidate. Keep the fixture's original
controller and DTO as the behavior reference. Compare omitted age, present age,
and parser rejection in the standalone harness. Separately verify host
reconstruction and endpoint interception before reporting support.

## Pilot confidentiality domain

The pilot uses synthetic person records from one workload. All calls to its
parser pool belong to the same confidentiality domain. Pass only the bounded
body and the fixed parsing contract. The host retains caller identity,
credentials and authorization state. A deployment that requires isolation
between requests or tenants is outside this pilot's scope.

A future session-scoped or disposable mode needs evidence for trusted
domain selection, child and descriptor inheritance at spawn, cancellation
through physical retirement, and absence of writable cross-domain sharing.
Observe those properties under ordinary exit, cancellation and worker failure
before assigning a stronger guarantee.
