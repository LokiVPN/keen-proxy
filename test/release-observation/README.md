# Disposable AMD64 observation

This branch adds a single GitHub-hosted synthetic observation of master
`de56664399e030650afabb9a75e995e790bf5459`, following failed run 52585514264.
Only branch creation starts the workload; dispatch and later pushes cannot
start another workload. Attempt 1 and the exact fork are required.

The private source snapshot retains all original gate decisions and socket
calls. An AST comparison removes observer calls and proves the executable
fixture logic unchanged. Binary hashes must match the failed AMD64 run.
Workload: 32 streams, daemon Go limit 320 MiB, original five-second socket
timeouts, original 5/30/20-second phases and acceptance thresholds.

Stream IDs come from unchanged synthetic payload patterns and are linked to
both socket tuples. Operation counters and monotonic timestamps identify
pending echo reads/writes; client partial send/receive counters, TCP_INFO,
queue ioctls and namespace ss snapshots never consume data. A timeout snapshot
is taken before handler closure. Original client-final remains separate from
sampler checkpoints. Partial sendall acceptance is an inferred counter delta,
not a partial return value: TCP_INFO and queue ioctl reads are not atomic.
Only stable operation samples should support ACK-progress conclusions.

Bounded artifacts exclude payload and credentials. Caps, missing telemetry,
missing stream correlation or observer CPU over 5% of two cores make this
observation inconclusive. An unchanged original failure is preserved as a
failure. A green observation never replaces the master release gates and
cannot establish that any earlier failure cause was fixed.
