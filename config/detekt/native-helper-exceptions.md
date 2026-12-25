# Reviewed native/helper exceptions

These exact declaration signatures are manually selected exceptions, not refreshed warning
inventories. The warning multiset files are unchanged. Existing `CurrentIssues` entries are
preserved; only the signatures below enter `ManuallySuppressedIssues`. No source annotation
bypasses the configured `ForbiddenSuppress` rule.

| Boundary | Accepted rule | Reason and executable guard |
| --- | --- | --- |
| Enforcer `SocketHelperMain.sendResult`, `SocketHelperProcess.executeAuthority`, `TraceeAuthorityProtocol.readRequest` | Throw count | Validate each private frame identity, bound and descriptor handoff before transfer. Authority protocol/helper contracts assert rejected frames and exact closure. |
| Enforcer `TraceeAuthorityHelper.serve` | Nesting | Nested arena, authority and acquired-descriptor scopes are the cleanup structure, not incidental control flow. Helper failure and installation ownership contracts exercise rollback. |
| Enforcer `TraceeProcAuthority.readable`, `readOnlyNul` | Throw count; loop jumps | Independent overflow, range, permission and malformed-map guards protect proc-memory access. Native authority tests cover unreadable memory and bounded read-only NUL capture. |
| Profiler `AgentDefinitionFile.decode` | Complexity; throw count | Every untrusted record field and identity collision is independently rejected before publication. Agent-definition decoder tests cover malformed headers, record lengths, duplicate identities, and unknown records. |
| Profiler `TierEBpfProgramBuilder.buildSysEnterProgram` | Method length | eBPF instruction ordering and patched jump offsets must be reviewed as one contiguous verifier program. Tier E builder and kernel smoke tests validate the emitted program. |
| Profiler private `TierEBpfProgramBuilder.buildSysEnterProgram` | Method length; complexity | The opt-in target gate, argument-read errors and admitted/submitted counters must remain within the same verifier-tested linear scan. Builder tests validate both mode shapes; rootful all-target integration reconciles emitted counts. |
| Profiler `TierEbpfEngine`, `install` | Class size; function count; install length and complexity | One native resource owner preserves map/link rollback and the legacy map layout; map-layout tests and rootful daemon and session fixtures validate both modes. |
| Profiler `TierEProfilerSession` | Function count | Capture admission and shutdown are owned by the same lifecycle as dictionary joining and drain; lifecycle tests verify gate closure before final drain. |
| Profiler `TierEKotlinDaemon.main`, `TierEDaemonService`, `dispatchEffect` | Main/dispatch length and complexity; service parameter count | Preserve one exact target-registration admission and terminal delivery boundary. Target-registration tests reject invalid opt-in; rootful registered helper fixture verifies completed JSONL and terminal report together. |

Note: The 6 Profiler/Tier-E rows above reside in `profiler-jvmti-ebpf-baseline.xml`. `platform-baseline.xml`, `enforcer-baseline.xml`, and `profiler-baseline.xml` have been retired (0 entries).

Compatibility shims use narrowly reviewed `UnusedParameter` annotations because removing the
parameters would break linkage, while using them would fabricate descriptor ownership. Their
adjacent rationale remains with the declarations.

The obsolete file/line approval audit was retired with operator approval on 2026-10-14.
Suppression enforcement remains with configured Detekt rules; active modules fail directly on Detekt warnings (`FailOnSeverity.Warning`), and the obsolete 42-file warning ratchet has been retired.

The thresholds, forbidden-suppression configuration, full warning inventories, and coverage
exclusions are unchanged. Future signature changes require re-review rather than a baseline refresh.
