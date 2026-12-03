# Portal codec and Protobuf comparison

Compare `PortalCodec` with one schema-driven decoder for issue 684. The candidate is standard Protobuf, not Fory or Kryo. This note does not change the codec, wire format, transport, or file-descriptor checks.

## Pins

| Input | Value |
|---|---|
| MazeWall revision | `dcfe4ac5b7823f6030b0443cc32af8afaf61738f` |
| JDK | `25.0.4.1.1` (Oracle GraalVM 25.4.4.1.1+1.1) |
| Runtime | `com.google.protobuf:protobuf-java:4.36.2` |
| Runtime SHA-256 | `0773e72eaf375e1285df330575bfec5bda5da674d544d0e142a17f89c8f754da` |
| Compiler | `com.google.protobuf:protoc:4.36.2:linux-x86_64`, `libprotoc 36.2` |
| Compiler SHA-256 | `f6ee22d65361338459208da8bff801c9ca689741cba9187b34990dd45198f864` |
| Gradle plugin | `com.google.protobuf` `0.9.4`, used only by the disposable fixture |

The fixture is `/tmp/opencode/portal-codec-684`. It is not a MazeWall project and is not on the published classpath. Reproduce the candidate rows with:

```sh
./gradlew -p /tmp/opencode/portal-codec-684 test --no-daemon
```

That command passed on 2026-12-03: 10 tests, 0 failures. The schema is receiver-owned:

```protobuf
syntax = "proto3";
message Probe {
  string first_name = 1;
  string last_name = 2;
  optional int32 age = 3;
  string decimal_text = 4;
  repeated string tags = 5;
  repeated Probe nested = 6;
}
```

The qualified baseline is the packaged `Person` case: omitted age is `0`, explicit age is `37`, an ignored display label stays host-owned, and an undeclared access level is rejected. [Person cases](../../../tests/consumers/portal-reconstruction/src/main/java/fixture/PersonCases.java) · [Harness result](../backlog/resolved/issue-20261203-020603-081-add-a-standalone-portal-reconstruction-harness.md)

## Honest values

| Case | Candidate | Baseline | Label |
|---|---|---|---|
| Omitted age | `hasAge()` is false and `getAge()` is `0`. | Omitted age becomes application value `0`, with no presence bit on `ParsedPerson`. | Candidate observed. Baseline observed in the packaged harness. |
| Explicit age `37` | `hasAge()` is true and the value is `37`. | Explicit age is `37`. | Both observed. |
| Absent versus empty tags | Clearing a repeated field produces the same bytes as never adding it. Both parse as zero tags. | No current codec test states this distinction. | Candidate observed. Baseline unverified. |
| Decimal text `1.0` and `1.00` | The two strings remain distinct. Protobuf has no decimal type in this schema. | `PortalCodec.Reader.bigDecimal()` accepts `1.25` and rejects a malformed decimal string without echoing it. [PortalCodecTest](../../../portals/runtime/src/test/kotlin/io/mazewall/portal/PortalCodecTest.kt) · [PortalReplyBudgetTest](../../../portals/runtime/src/test/kotlin/io/mazewall/portal/PortalReplyBudgetTest.kt) | Candidate observed for text. Baseline observed for its own decimal string, not for Protobuf text. |

## Schema and invalid replies

These rows are not honest-value results.

| Case | Candidate | Baseline | Label |
|---|---|---|---|
| Unknown field | Field 15 is retained. `parseFrom` returns a message. | The packaged fixture rejects undeclared `accessLevel`. | Candidate observed. Proto3 documents that unknown fields are preserved. [Unknown fields](https://protobuf.dev/programming-guides/proto3/#unknowns) |
| Duplicate singular age | Ages `1` then `37` parse as `37`. No failure. | Duplicate string map keys throw `PortalMalformedPayloadException` before the map is returned. That is a different rule. [PortalCodecTest](../../../portals/runtime/src/test/kotlin/io/mazewall/portal/PortalCodecTest.kt) | Candidate observed. Proto3 documents that the last singular value is the one exposed. [Last one wins](https://protobuf.dev/programming-guides/proto3/#field-labels) |
| Truncation and overlong length | A short buffer and a string length of 127 with no bytes throw `InvalidProtocolBufferException`. No message is returned. | Trailing unconsumed bytes fail `requireExhausted()`. | Candidate observed. Baseline observed for trailing bytes, not for this Protobuf length form. |
| Trailing `0` byte | `parseFrom` throws `InvalidProtocolBufferException`. | Same trailing-byte test as above. | Both observed for their own parsers. |
| Nesting | A 101-deep `nested` message fails with a recursion error before a message is returned. The exact default constant was not printed. | Schema depth is fixed by the generated contract. `PortalReplyBudget` is a byte reservation, not a Protobuf recursion limit. | Candidate observed. Baseline is a different mechanism. |
| Size | `parseFrom` accepts a small valid message with no caller size limit. `CodedInputStream.setSizeLimit(1)` then fails. | `PortalReplyBudget` reserves from `maxResponseBytes` before decode. `collectionCount()` rejects a count above 16,384 and an aggregate above the writer cap. | Candidate observed. Baseline observed. The limits are not interchangeable. |

## Host construction

`parseFrom` constructed a generated `Probe` only. The fixture classpath does not contain `ParsedPerson`, and none of the tests construct it. No application constructor, setter, or equality method ran during candidate parsing. That is observed for this fixture.

The current generated codec can still call a DTO constructor after payload exhaustion for deferred records. Map-key equality is a separate resolved issue. Protobuf does not remove the later host mapping step: optional age presence, ignored display label, decimal parsing, unknown-field rejection, and duplicate rejection would still be MazeWall checks after `parseFrom`.

## Maintenance

Protobuf owns `protobuf-java` and `protoc`. MazeWall would own the schema, the generated message, the mapping into application values, unknown-field and duplicate policy, and the reply budget. A runtime or compiler upgrade requires regenerating the fixture schema and requalifying the rows above. No fork or undocumented hook was required to observe these results. No documented binary parse setting rejected unknown fields or duplicate singular values.

## Verdict

Reject this candidate as a Portal decoder. Keep `PortalCodec` as the current baseline.

Unknown fields and duplicate singular values return a message. Those are documented Protobuf results, and the fixture observed both. A later mapping step would still be required for `Person`, so this candidate does not make the host reconstruction smaller. Independent authorization remains the host's check on either path. There is no Protobuf prototype.

This note does not decide that a custom codec is safer or cheaper than every maintained backend. That question remains open in [issue 684](../backlog/issue-20261203-020603-684-compare-the-portal-codec-with-one-schema-backend.md).

| Guarantee | Owner | Result |
|---|---|---|
| Structural limits | Portal reply budget and codec today. Protobuf recursion and optional size limits are separate and incomplete for this contract. | Observed separately. |
| Locally selected reconstruction | The receiver schema is local, but `parseFrom` does not enforce the Portal field policy. | Observed. |
| Independent authorization | Host, for either decoder. | Unchanged. A matching value is not authorization. |
