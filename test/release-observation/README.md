# Bounded ARM64 diagnostics

Only creation of `test/ci-v018-crash-awg` in repository 1467580052 runs these
two independent jobs, after shared CI contract checks. Attempts after the
first are rejected. Later pushes do not repeat either workload. Migration,
Release, tags, master and publication are outside this workflow.

Run 52567336770 passed all 11 contracts but stopped on README language policy
before either workload started. Its immediate corrective successor is also
admitted, preserving the limit of one AWG workload.

All tests, compilation and VMs run on GitHub-hosted CI. Runtime binaries and
the OpenWrt controller come from the frozen source
`dec54b40de04790aefb36494e8cd32578fa58059`. The AWG manifest must match the
retained daemon/server binary hashes. Missing evidence remains a failure.

## Corrected OpenWrt crash test

The normal QEMU test now selects the procd instance rather than `pidof`.
It requires two consistent samples of a live main daemon, its executable,
starttime, active marker matching that PID and newer than its start, and
IPv4/IPv6 jumps. Helpers, launchers, zombies and stale markers are rejected.
Each signal revalidates that identity in the signaling shell. Signal status,
death of that exact PID/starttime, restart readiness, second signal/death,
stop status and the original nft/policy-rule cleanup assertion are separate.
The test also checks table 120 routes. Before/after snapshots and each verdict
are retained. CI regression tests reject failed kill plus successful stop.

The test installs `coreutils-stat` explicitly for marker freshness checks
and retains rejected identity stages and stderr. The initial corrected
QEMU run stopped before any signal because identity capture returned empty;
its immediate dependency/capture correction runs QEMU alone. AWG remains
limited to its one completed workload.

The firmware remains OpenWrt 25.12.6 aarch64, 256 MiB RAM and two vCPUs.
The original QEMU emulation reboot skip remains visible. This proves neither
hardware behavior nor migration from published v0.17.0 assets.

## AWG observation

Run the original 32-stream workload once: MTU 1280, S4=12, 5/30/20-second
phases, two-second progress rule, original five-second echo I/O timeout,
320 MiB daemon Go limit, 384 MiB RSS ceiling, two CPU quota/affinity 0-1,
2 GiB container RAM and swap disabled. No timeout or criterion is relaxed.

An AST check proves that removing observer calls restores the executable
fixture AST. The original socket `send`, `sendall` and `recv` calls stay
intact. Synthetic tuples and existing payload patterns map all 32 streams.
Client send returns, partial writes, verified reads and echo operation
IDs/start/end/timeouts are retained. For interrupted echo `sendall`, the
change in cumulative ACKed bytes plus Send-Q measures partial bytes accepted
by TCP without replacing its whole-call timeout semantics.

Client/echo non-consuming TCP_INFO samples run every 100 ms. Router and
sbserver namespace `ss -tinmeH` snapshots run at most every 200 ms, retaining
socket tuples, queues, ACKs, windows, retransmissions and memory. All share
the guest monotonic clock and include query intervals. First failure and
final snapshots are saved before cleanup, along with scheduler/cgroup data.
These are kernel boundaries; internal gVisor/AWG queue ownership remains
unobservable without separately authorized runtime instrumentation.

Capture is bounded to 16 MiB per time-series file, 2 MiB per checkpoint and
64 echo connections. Observer CPU includes sampler, callbacks and child
`ss` processes; above 5% of the two-core observed budget makes timing
inconclusive. Missing mapping, telemetry or a cap hit also invalidates timing
inference. A successful diagnostic never erases a failed release gate.

Artifacts contain synthetic counters and bounded verdicts, retained 14 days.
Configs, keys, payload bytes, disks and raw private logs stay on the disposable
runner. The previous observations are runs 50109105869 and 50226695719;
each needs its own retained identity and chronology when comparing results.
