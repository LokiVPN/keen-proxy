# Disposable AMD64 observation

This branch adds a single GitHub-hosted synthetic observation of master
`de56664399e030650afabb9a75e995e790bf5459`, following failed run 52585514264.
The original branch-creation observation was run 52703019848. One separately
authorized follow-up measures exclusive observer CPU. Only an ordinary push
whose previous head is `52ecd1542c6a6cc2e3627a122b4a9ca10f0cbb69` can start
it. The new head must be a direct child of that commit. Later pushes, forced
pushes, dispatch and repeated attempts cannot start another workload.
Attempt 1 and the exact fork are required.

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

Exclusive CPU is the sum of disjoint observer scopes on each fixture thread
and user/system usage from wait4 for each owned namespace-capture PID.
Nested scopes are counted once. The sampler uses its whole thread CPU clock,
including startup and stopping; callback threads include only observer code,
never surrounding client or echo I/O. Module initialization, setup, metadata
and final checkpoints are included. The terminal counter read bounds the
measurement; serialization of that terminal receipt follows the read.
Popen retains the sole wait owner, including timeout/kill cleanup; waited
descendant CPU is included in its parent's receipt without adding it twice.
The fixed namespace command executes nsenter/ss, with no workload children.

Per-role summaries retain thread IDs/categories and child PID, parent PID,
start/reap brackets, exit status, user/system CPU and completeness. Missing
receipts, unsettled observer threads or inconsistent totals fail admission.
`cpu-accounting.json` preserves those raw components and both calculations
over the unchanged two-core resource span. Legacy callback/sampler/shared
RUSAGE_CHILDREN counters remain comparison evidence only: their child bucket
may include client/curl CPU and does not decide the corrected quality gate.
The old failed quality verdict is unchanged. Socket and namespace target
periods remain 0.1 and 0.2 seconds; limits, timeouts and all mappings remain
unchanged. Corrected accounting does not promise a lower cost or a pass.
