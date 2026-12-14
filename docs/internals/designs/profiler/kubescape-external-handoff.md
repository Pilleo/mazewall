# Kubescape External-Repo Integration Handoff (Track 4 Reference)

These 14 items track work in external Kubescape repositories (`kubescape/node-agent` and `kubescape/storage`) or cross-repo offline-bundle integration pilots rather than defects in Mazewall's own codebase. Their individual backlog files are archived as `superseded` under [the resolved backlog directory](../../backlog/resolved/) so active Mazewall debt stays focused on in-repo code.

| Historical Backlog ID | Target External Scope | Summary |
|---|---|---|
| [issue-20261003-180846-912](../../backlog/resolved/issue-20261003-180846-912-align-kubescape-hotspot-contribution-dependency-an.md) | `kubescape/node-agent` & `kubescape/storage` | Align HotSpot contribution dependency versions and `ApplicationProfile` schema contract |
| [issue-20261019-071745-155](../../backlog/resolved/issue-20261019-071745-155-release-hotspot-bridge-v0-2-0-and-pin-actual-provi.md) | `hotspot-bridge` / Kubescape consumer | Publish/tag `hotspot-bridge v0.2.0` and pin upstream provider consumption |
| [issue-20261019-083248-888](../../backlog/resolved/issue-20261019-083248-888-fix-pre-existing-storage-watcher-identity-test-dat.md) | `kubescape/storage` | Fix pre-existing watcher identity test data race in upstream `storage` checkout |
| [issue-20261019-113411-720](../../backlog/resolved/issue-20261019-113411-720-repair-node-agent-legacy-package-guard-target-afte.md) | `kubescape/node-agent` | Repair legacy package-guard Makefile test target after upstream test relocation |
| [issue-20261019-114426-737](../../backlog/resolved/issue-20261019-114426-737-preserve-hotspot-terminal-status-write-failures-th.md) | `kubescape/node-agent` | Preserve terminal status write failures through pending storage cleanup |
| [issue-20261019-170844-967](../../backlog/resolved/issue-20261019-170844-967-deliver-hotspot-container-lifecycle-events-after-w.md) | `kubescape/node-agent` | Deliver HotSpot container lifecycle events reliably after watcher startup |
| [issue-20261019-170845-352](../../backlog/resolved/issue-20261019-170845-352-retain-late-hotspot-admission-failures-in-the-acti.md) | `kubescape/node-agent` | Retain late HotSpot admission failures on the active command owner |
| [issue-20261019-170845-693](../../backlog/resolved/issue-20261019-170845-693-reject-unsaveable-hotspot-publication-after-the-fi.md) | `kubescape/node-agent` | Reject unsaveable HotSpot `ApplicationProfile` publication after final snapshot |
| [issue-20261022-223621-210](../../backlog/resolved/issue-20261022-223621-210-persist-decoder-accepted-hotspot-readiness-before-.md) | `kubescape/node-agent` | Persist decoder-accepted HotSpot readiness prior to workload gates |
| [issue-20261022-230122-825](../../backlog/resolved/issue-20261022-230122-825-bind-hotspot-workload-oracle-tids-across-pid-names.md) | `kubescape/node-agent` | Bind HotSpot workload oracle TIDs across PID namespaces |
| [issue-20261023-074235-300](../../backlog/resolved/issue-20261023-074235-300-bind-hotspot-capture-and-profile-image-identities-.md) | `kubescape/node-agent` | Bind capture and profile image identities across digest resolution |
| [issue-20261023-085514-293](../../backlog/resolved/issue-20261023-085514-293-keep-hotspot-offline-bundle-acceptance-fail-closed.md) | `kubescape/node-agent` / VM runner | Keep offline bundle acceptance fail-closed and producer checks intact |
| [issue-20261023-234809-248](../../backlog/resolved/issue-20261023-234809-248-carry-kernel-symbol-permission-into-the-opt-in-hot.md) | `stack-attribution` / Kubescape runner | Carry `CAP_SYSLOG` / kernel-symbol permissions into opt-in node runner |
| [issue-20261026-180425-600](../../backlog/resolved/issue-20261026-180425-600-accept-valid-relative-oci-layer-root-directories-w.md) | Offline OCI image unpacker | Accept valid relative OCI layer root directories without path traversal weakening |
