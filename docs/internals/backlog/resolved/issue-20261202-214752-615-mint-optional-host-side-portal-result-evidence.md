---
title: "Mint optional host-side portal result evidence"
severity: "MEDIUM"
status: "resolved"
priority: medium
dependencies: []
component: "portal-runtime"
target_modules:
  - ":portals:runtime"
target_files:
  - "docs/guides/portal-service-isolation.md"
target_symbols: []
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Mint optional host-side portal result evidence

**Context:**
A portal result is an ordinary `T`. Nothing in the type distinguishes a host-built value from a worker-supplied one. Security-sensitive host APIs may want evidence that a named check passed. That evidence must be optional. Existing methods keep returning `T`.

Do not add `Trusted<T>`, a public `VerifiedResult` constructor, or a marker interface the worker or a caller can implement. Generics are erased and casts forge them. Evidence is a token minted by a specific host function, bound to a canonical byte snapshot of the input and the result, not to object identity. Worker DTOs are not deeply immutable. Verification does not mean the worker did not exfiltrate data, and it does not mean the value is authorized. Base64 canonical re-encode is one predicate. JSON canonicalization is a different problem and is not included. Not an M1 gate.

**Needed:**
1. Prototype a host-only `CanonicalBase64Match` helper. It is not a `BoundaryTypes` kind and is not encoded. Define the alphabet, padding and canonical encoding rules. Use the same immutable input snapshot for submission and verification. Snapshot the returned bytes before comparing their canonical re-encoding with that input.
2. Restrict token creation to the verifier. Make the privileged consumer obtain the bytes from the token's immutable result snapshot; it must not accept a separate result object alongside the evidence. Do not expose mutable aliases to the snapshot.
3. Leave ordinary portal methods returning their existing DTOs. The codec neither accepts nor emits the token. Defer a generic evidence API until another predicate demonstrates a shared need.

**Acceptance:**
- Only the host verifier can mint the token. The codec has no generated constructor or encoding for it.
- Mismatches and noncanonical input yield no token. Mutating the original inputs, result or an exposed copy cannot change the bytes consumed through an issued token.
- No generic trust wrapper is added.

## Verification (2026-12-04)

The public Portal guide includes a host-application prototype for the single CanonicalBase64Match predicate. The verifier retains the original byte snapshot, forwards equal bytes through a separate owned copy, snapshots the reply, and verifies its exact standard padded re-encoding. An issued token owns the verified result and gives the privileged consumer only defensive copies.

The exact guide snippet compiled with kotlinc. A runnable probe accepted canonical standard alphabet and empty input, rejected wrong content, missing padding, nonzero unused bits, a trailing newline and URL-safe alphabet, and checked isolation from mutation of input, submission, worker result, and exposed copies. A separate compilation trying to call the token constructor failed on private visibility. No Portal API, boundary type, or codec changes were needed.
