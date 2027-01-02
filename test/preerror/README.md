# Pre-error diagnostic candidate — incomplete, not executable acceptance

This test-only candidate belongs to `test/awg-preerror-state`, directly based on
`6c52e7e18249f5af9bce028cf55bc4f546c4c1bd`. It is not installed into master,
the module cache or the default fixture. No workload or CI run has verified it.

`prepare.py` stages a frozen checkout and checks the original Python AST after
removing only observation hooks. The shell driver, Docker arguments, workload,
I/O calls and exceptions, memory limits and timeout decisions stay unchanged.
Only prepared fixture copies and a Go overlay are instrumented. Both binaries
would use the same exact gVisor/sing-tun pins with that recorded overlay.

`native.py` retains independent begin/outcome records around the actual native
sendall/send/recv, complete-write frontiers, first-256-byte pattern hashes,
fresh process/thread/socket identities, bounded TCP_INFO records and raw owned
child wait4 receipts. Records are written before closure, with exclusive file
creation, a 16 MiB cap per journal and explicit overflow. No payload is saved.
The first 256 existing pattern bytes are used locally to verify a logical
stream; time proximity supplies no identity. Original I/O still executes and
original errors still propagate when collection fails. Such a failure must
reject diagnostic quality rather than silently remove an event.

`endpoint.go.in` supplies a test-build-only fresh locked endpoint view and a
200 ms sampler. It does not mislabel a cached per-packet TCPProbe callback as a
fresh sample during silence. Every endpoint has an assigned retained generation
and an initial-pattern hash; no packet header or traffic content is serialized.
The sampler has fixed frame, endpoint and byte limits. Both native and gVisor
records preserve capture intervals so a terminal or straddling sample cannot
be substituted for a pre-error one.

## Blocking accounting boundary

The implementation is NOT ready for its authorized real-workload run. Native
scope CPU and Go sampler-thread CPU are lower bounds, not a complete observer
numerator. The latter does not enclose sampler termination, and Go allocation,
GC and scheduling effects plus the added endpoint-read branch are not separately
normalized from genuine workload. Raw child wait4 includes those costs but is
mixed; it cannot be assigned wholly to diagnostics or reduced by an assumed
normal-work zero. The fixture's own final persistence/tail, the collector's
measurement work and subsequent gather/upload have no completed external
normalization boundary here. No missing term may be treated as zero. No 5%
claim or alternative admission is implemented.

Before enabling a CI workload, complete an externally enclosed lifetime receipt
for every changed mixed participant and pure helper, preserving nonzero exits,
PID/starttime/namespace, nonoverlapping subtraction and the existing observation
window with its two-CPU denominator. A conservative diagnostic upper bound is
acceptable only if every omitted cost is enclosed, rather than imputed.
Then integrate the actual consumer and mutation regressions for the complete
connection/operation/timeout bijection, sample coverage and all final counters.

`test_native.py` contains CI-only unit regressions for the producer's I/O outcome,
frontier, missing/foreign identity, complete-prefix and overflow behavior. They
have been written but NOT run. They are not end-to-end witnesses, a cost
measurement or a substitute validator for the real path. The Go overlay has
not been compiled. No workflow, push or CI dispatch should be added until the
accounting blocker and consumer are resolved. Keep the previous excluded AWG
job, command and guard unchanged.
