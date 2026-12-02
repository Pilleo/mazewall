# Optional Portal Landlock audit collector

Use the collector on Linux hosts where the administrator has enabled kernel
auditing and the kernel emits Landlock access and domain records. It uses
Python 3.12+ on x86-64 or AArch64. It joins the Linux Audit multicast group with
`CAP_AUDIT_READ` and works alongside an existing audit daemon. It never
changes audit configuration. The collector and the Portal application must
share the host PID view. The collector must be able to read the worker's
`/proc/<pid>/stat`, and the audited path must match the path seen by the worker.

Run the collector as a dedicated service account. Grant the capability to
that service only. Provision an administrator-controlled socket directory
writable by the collector and traversable by the application's group. A
collector instance accepts a single application UID and sets the socket mode
to `0660`. Run the following in that service, substituting numeric identities
and a directory with the corresponding ownership:

```sh
python3 landlock_audit_collector.py /run/mazewall/portal-audit.sock APP_UID APP_GID
```

Configure `PortalDenialObservation.collectorUser` with that service account's
local username. Keep the collector account and socket directory under operator
control. For service startup, use a service-owned runtime directory and let
the service manager remove its contents on stop. Investigate stale sockets
before removing them on an unmanaged host.

The collector periodically verifies its audit subscription with a harmless
denied file read. At worker startup, it matches a dedicated denied read
against the kernel's domain allocation and the worker's PID identity. That
canary is excluded from reported evidence. A disconnected runtime can
reattach to the same collector while its verified registration survives.
Restart the Portal runtime after a collector process restart to verify fresh
workers. Audit receive loss invalidates coverage and requires a collector
restart. Default deployments do not run the collector or enable audit.
