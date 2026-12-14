---
title: "Fix pre-existing storage watcher identity test data race"
severity: "MEDIUM"
status: "deferred"
priority: high
dependencies: []
component: "profiler"
target_modules: []
target_files:
  - "docs/plans/2026-10-19-hotspot-companion-local-evidence.md"
target_symbols:
  - "TestFileSystemStorageWatchReturnsDistinctWatchers"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Fix pre-existing storage watcher identity test data race

**Context:**
Storage full race suite exposes reflect.DeepEqual through assert.NotEqual on live watcher structs, racing context/cancel internals. Reproduced independently in exact committed storage61f0be2 archive with go test -race ./pkg/registry/file -run '^TestFileSystemStorageWatchReturnsDistinctWatchers$' -count=1. Keep separate from operator-approved ContainerProfile Create response change; retain failure logs.

**Needed:**
1. In a separately scoped storage change, assert pointer/channel identity without deep-reflecting live synchronization state and own/join disposable watchers; prove race suite no longer fails while preserving distinct watcher contract

---

## Deferral Reason & Unblock Path

**Reason:** Depends on external Kubescape repositories (`kubescape/node-agent`, `kubescape/storage`), external bridge publication, or live Kubernetes persisted-profile cluster qualification outside this repository, scheduled for Track 4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`).

**Unblock Path:** In Track 4, check out the external Kubescape fork/cluster testbed alongside pinned collector/bridge artifacts, run the required race and persisted-profile cluster qualification suites, record CI/cluster receipts, and archive.

<!-- id: issue-20261019-083248-888-fix-pre-existing-storage-watcher-identity-test-dat  file: issue-20261019-083248-888-fix-pre-existing-storage-watcher-identity-test-dat.md -->
