# Disposable ARM64 observations

This branch adds only isolated tests and one workflow. Application sources,
dependencies, standard CI, master, release tags and publication rules are not
changed. All tests, compilation and VMs run on GitHub-hosted CI; no local
execution is supported. These observations are outside release acceptance.

The only trigger is a push to `test/ci-release-v0.18.0-migration` in repository
1467580052, the release fork declared by the tagged bootstrap. Checkout and upload actions are pinned by SHA,
checkout does not persist credentials, and permissions are read-only.
There are no repository secrets, writer credentials or publication steps.
The first head's CI 50225929435 passed all new contracts but failed the
unchanged language policy before either observation ran. Its exact immediate
corrective successor is admitted once; otherwise the observations run only
on branch creation. Subsequent metadata-only
continuations cannot silently repeat them. There is no manual-dispatch,
pull-request or tag trigger and no automatic rerun. A separately authorized
new observation requires an explicit reviewed decision.

CI first runs the test-code contract checks and language check. The two
observations and migration admission are then independent; one failed
observation does not cancel the other. Missing migration packages do not stop
either observation.

## AWG hypothesis and measurements

Run the original 32-stream ARM64 stress profile exactly once from source
`dec54b40de04790aefb36494e8cd32578fa58059`: MTU 1280, S4=12, 5/30/20-second
phases, two-second progress rule, 320 MiB daemon Go limit, 384 MiB RSS ceiling,
two CPU quota/affinity 0-1 and 2 GiB with swap disabled. No timeout, load,
retry, protocol, payload or verdict code is changed.

The observer is inserted only into a private copy of the Python fixture.
An AST check in CI proves that removing observer calls restores the exact
original executable fixture AST. The Go programs are unmodified; their hashes
must match the retained exact-source controls. The original `sendall` and
`recv` calls remain intact. Failure or missing evidence is preserved, not
replaced with another run.

The hypothesis distinguishes a write deadline despite incremental transport
progress from a stopped delivery/window/retransmission boundary or scheduling
pressure. Existing synthetic page patterns map echo connections to stream
numbers; no new traffic fields or useful payload bytes are recorded. The
observer records operation IDs/start/end/timeout, requested and completed byte
counts, stable-operation TCP bytes sent/ACKed/received, queues/notsent/window,
retransmission/backoff counters, client verification, echo-thread schedstat,
daemon/server thread schedstat, cgroup throttling and CPU/memory PSI.

All network namespaces share the guest monotonic clock. Each 100 ms sample has
begin/end stamps; operation changes during a socket query are marked unstable.
Wall-clock pairs are for audit, not cross-run ordering. Capture is capped at
16 MiB per file and 64 observed connections. Pattern mapping must cover all
32 streams. Callback CPU/wall and sampler CPU costs are recorded; measured
observer CPU must stay within 5% of the two-core observed time budget. This
measures observer work, not a causal comparison with a new unobserved run.
Missing telemetry, failed mapping, a cap hit or excess cost makes timing
inconclusive. Neither non-reproduction nor a passing diagnostic erases a
failed release measurement.

Within the same mapped pending write, advancing ACK/byte counters support
whole-call deadline expiration despite progress. A stable queue/ACK plateau
locates the last observed progress boundary; matching runnable-delay or
throttling data can support scheduling pressure. Socket closure and missing
mapping cannot prove those hypotheses. The saved green CI controls are
comparisons, not acceptance substitutes or a new workload.

## OpenWrt hypothesis and measurements

Use the exact original OpenWrt 25.12.6 aarch64 package scenario and its ordinary
CI build, 256 MiB VM and two virtual CPUs. Keep original PID selection,
polling, kill/stop ordering and assertions. No wait-for-success replacement is
added. The observer retains selected `pidof` values alongside procd PID,
process starttime/state/purpose and startup marker. It records helper versus
daemon identity without storing argv, separate kill and stop exit codes,
cleanup/ownership marker presence, exact original nft/rule assertion inputs
and post-verdict nft/IPv4/IPv6 rule state.

The hypothesis is a transient helper/stale readiness/unsuccessful kill versus
residual cleanup after a confirmed daemon death. The semicolon behavior is
retained; successful stop does not silently become proof of successful kill.
Extra selection reads have guest timing stamps and host SSH intervals. They
perturb timing, so this is not an unobserved timing control. No automatic PID
or cause attribution is made. Original emulation reboot skips remain visible
here and do not count as real migration reboot evidence.

## Blocked migration and retention

`migration-input.json` initially contains no Release run or draft identity.
The admission job reports **BLOCKED**, with no VM or substitute packages. See
`../release-migration/README.md` for dynamic successful-run input, exact real
draft hashes, one-day artifact retention, every-subject attestations and the
full upgrade/reverse/interruption/rollback/reboot/ownership-loss scenario.

Uploaded artifacts contain bounded synthetic metrics and original verdicts
only, retained seven days. No payload, configs, tokens, private keys, disks,
private logs or operator reports are uploaded. Raw fixture output stays on
the disposable runner. Standard failed evidence and release publication rules
remain authoritative regardless of this workflow's result.
