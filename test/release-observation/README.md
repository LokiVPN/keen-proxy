# Disposable AMD64 observation

This branch adds a single GitHub-hosted synthetic observation of master
`de56664399e030650afabb9a75e995e790bf5459`, following failed run 52585514264.
The original observations were runs 52703019848 and 52707092399. The next
authorized experiment reuses persistent namespace collectors. Only an ordinary push
whose previous head is `728d68daf0456d09eba8dd04c38c0b96a0448c13` can start
it. The new head must be a direct child of that commit. Later pushes, forced
pushes, dispatch and repeated attempts cannot start another workload.
Attempt 1 and the exact fork are required.

The next successor after 728d68da is a prerequisite-only OpenWrt transport
probe. Its AWG job stays excluded by the prior-head guard: it does not repeat
the non-reproducing workload. Validation remains mandatory. The ARM64 job
uses the original source's pinned 24.10.5 rootfs/checksum, records effective
wget/opkg/resolver/feed details and runs verbose opkg update/download without
installing packages or building/running the application. Current transport
success does not establish the historical failure cause or LuCI relay acceptance.

Probe 52868309381 stopped before network access because its disposable rootfs
lacked /var/lock. The successor restores mkdir of /var/lock, /var/run and
/tmp/run exactly as original test/luci/container.sh does before opkg. This
probe setup defect is separate from the historical package-download error.

Run 52814668767 passed transfer but exceeded the observer budget at
5.7102251%. Its successor removes duplicate kernel-record decoding: the
collector formats lookup text from its already validated record, while the
parent preserves raw records without re-inflating them. Thread-local identity,
clock and ledger row are initialized once per thread instead of per callback;
all scope timer reads, nesting rules, active-clock locks and accumulated CPU
remain unchanged. This is a measured-hot-path hypothesis, not a promised pass.

Run 52860578645 still exceeded 5% with complete transfer and receipts. Its
successor corrects a parity defect: inet_diag now uses the original ss default
connected-state filter, excluding LISTEN, CLOSE, TIME_WAIT and SYN_RECV.
The persistent implementation had accidentally added TIME_WAIT buckets,
including thousands from synthetic API polling. Established flow identity,
FIN/CLOSE_WAIT transitions, first-error/final hooks, both address families and
all original ss-covered states remain observed at the same cadence. A CI
contract creates an actual TIME_WAIT socket and checks parity against the
original ss command; the existing 32-flow and IPv6 contracts remain required.

Run 52861826334 confirmed state parity and full transfer/receipts, but failed
CPU admission at 6.9618182%. The next experiment measures collector CPU per
IPv4/IPv6 dump, send and receive calls to distinguish kernel collection from
formatting/serialization before choosing another optimization. Raw process
user/system counters bracket disjoint family phases; thread CPU brackets
cover send/recv calls. These are diagnostic subsets already included in
lifetime wait4 usage, never extra numerator terms or subtractions. All added
instrumentation CPU remains charged, including startup and stopping. No
cadence, ABI/state coverage, cap, workload or acceptance threshold changes.

After standard master CI 52864148395 reproduced an unobserved echo write
timeout, its successor targets the missing pre-close boundary. The first
timed-out echo handler additionally snapshots both tracked namespaces before
closing its socket, retaining its original operation/ACK/partial-write data
and actual capture brackets. Only that failed handler performs the extra
capture, after the unchanged I/O timeout. Successful I/O, periodic sampling
and original verdicts are unchanged. Its extra collector PIDs are measured
through wait4 exit at echo shutdown; missing targets/capture remains a quality
failure. Captures are sequential and non-atomic, not exact simultaneous state.

The same diagnostic CI separately preserves DNS, curl/TLS/HTTP results and
bodies for the failed LuCI libcurl4 URL and its package index, without package
installation or retries. These are current hosted-runner transport observations,
not a rerun of the failed OpenWrt opkg environment or proof of past availability.
They run outside the measured AWG span and are never used to waive LuCI gates.

The private source snapshot retains all original gate decisions and socket
calls. An AST comparison removes observer calls and proves the executable
fixture logic unchanged. Binary hashes must match the failed AMD64 run.
Workload: 32 streams, daemon Go limit 320 MiB, original five-second socket
timeouts, original 5/30/20-second phases and acceptance thresholds.

Stream IDs come from unchanged synthetic payload patterns and are linked to
both socket tuples. Operation counters and monotonic timestamps identify
pending echo reads/writes; client partial send/receive counters, TCP_INFO,
queue ioctls and namespace inet_diag snapshots never consume data. A timeout snapshot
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
Each namespace command executes nsenter/Python once, with no workload children.
Its persistent netlink socket requests both IPv4 and IPv6 TCP dumps at the
same scheduled instants. Complete multipart responses, sequence numbers,
namespace identity, kernel ABI lengths and capture bounds are checked.
Interrupted dumps, missing established TCP_INFO/skmem, timeout, EOF or a
nonzero collector exit fail quality. Each collector closes and is reaped
before the final CPU receipt, so wait4 includes startup, all samples, pipe
serialization, shutdown and every collector thread through process exit.

The `sockets` array retains lossless zlib+base64 inet_diag_msg records, with
encoding identified per capture. `namespace_collector.decode_record` decodes
tuples, cookie/inode, timer expiry in milliseconds, byte queues, memory
counters and TCP_INFO fields. Raw attributes retain additional kernel fields.
The compact `output` text supports tuple/ACK/window lookups; it is not the
complete ss text format. Admission also requires all 32 LAN and WAN tuples
to have namespace evidence. Per-file and per-capture caps remain unchanged.

Per-role summaries retain thread IDs/categories and child PID, parent PID,
start/reap brackets, exit status, user/system CPU and completeness. Missing
receipts, unsettled observer threads or inconsistent totals fail admission.
`cpu-accounting.json` preserves those raw components and both calculations
over the unchanged two-core resource span. Legacy callback/sampler/shared
RUSAGE_CHILDREN counters remain comparison evidence only: their child bucket
may include client/curl CPU and does not decide the corrected quality gate.
For persistent children this legacy bucket receives the shared child delta
at collector stop, alongside deltas around captures. Its timing convention
changes because a live child has no reaped CPU yet; exclusive per-PID wait4
remains the scoring method. Both raw components and the same two-core/span
denominator are retained. Parent receipt serialization after its final
counter read remains outside that explicitly bounded parent measurement;
the collector processes themselves are measured through actual exit.
The old failed quality verdict is unchanged. Socket and namespace target
periods remain 0.1 and 0.2 seconds; limits, timeouts and all mappings remain
unchanged. Corrected accounting does not promise a lower cost or a pass.

The next isolated comparison runs no AWG or LuCI. It compares the unchanged
two-family collector against Linux TCPDIAG_GETSOCK compatibility dumps, which
return both IPv4 and IPv6 in one TCP-table walk, at the same 0.2-second target.
Static IPv4 and IPv6 sockets retain unread bytes for ACK/window/queue/cookie
parity checks and comparison with original ss output. Original/combined order
is reversed in a second pair; all samples and CPU receipts are retained.

An external harness owns those synthetic sockets; pure collector workers own
no workload. Their lifetime wait4 includes imports, collection, serialization
and exit. Separately reaped child receipts are subtracted only to show direct
parent CPU; the scored worker total already includes them once. A boundary
contract deliberately spends CPU after its internal final read and creates
nonzero/timeout children. Missing data fails the comparison. Harness/fixture
CPU is outside worker CPU and no AWG denominator or quality gate is changed.
This establishes an external boundary for pure observer processes; it does
not yet close the terminal tail in the mixed-process AWG fixture. AWG remains
disabled pending results and a separately verified integration of that boundary.

The first comparison preserved all 68 fixture endpoints and reduced full
worker CPU by 25.44%, which is insufficient to project admission under 5%.
The successor additionally compares lossless unsqueezed raw records against
per-record zlib encoding, retaining the same raw-byte and capture-size caps.
It retains encoding CPU as an overlapping diagnostic subset of lifetime CPU,
never as a subtractable cost. Both orders and all three encodings/requests
are measured; stable TCP counters and skmem are compared as well as tuples
and ss queues. No new AWG or LuCI runs are enabled by this comparison.

The raw-record comparison preserves the data and saves 44.34% against the
original collector in that static experiment. This predicts neither the
loaded cost nor a full-quality pass. Before another load, terminal_cpu tests
a separate mixed-worker exit boundary. After all fixture work and children
settle, retain process SELF and all-reaped-CHILDREN counters, then serialize
the final observer ledger. External wait4 through actual exit, minus those
two baseline counters, encloses the final serialization/shutdown CPU.
Add that tail once to separated observer scopes and owned-child receipts;
never add all fixture children to the observer numerator. Live threads,
children, missing or mismatched receipts invalidate this boundary.

The caller must prove no workload or later workload exit callback runs after
the terminal boundary. The synthetic contract includes workload after the
earlier observer finish, an unrelated busy child, actual observer child CPU,
nonzero normal exit and deliberate CPU after the last internal counter.
This is a CI prerequisite for integration into the actual fixture supervisors;
the existing AWG quality gate is not changed or newly certified by it.

The terminal contract passed for exit 0/7 while excluding late fixture work
and unrelated child CPU. The remaining integration issue is that container
PID 1 has no ordinary wait4 parent in the diagnostic controller. An isolated
host contract now tests PTRACE_SEIZE final wait4 from a non-parent, forwarding
signals without syscall or memory tracing. The original parent must still
reap its original PID/status. Exact external wait4 also measures the entire
supervisor/sudo lifetime; its own previously reaped tracee CPU is normalized
out rather than charging workload CPU again. All raw counters are retained.
No attach failure or missing receipt is accepted as successful accounting.

The validated raw collector is now selected by the diagnostic observer's
real persistent Collector API; the legacy path remains the comparison
control. The bounded writer rejects a full 16MiB file without a partial frame
and marks collection incomplete. This stage tests those real APIs and the
non-parent kernel boundary before enabling any AWG load. Actual PID-namespace
mapping and proof of no workload after the real terminal hook still require
integration evidence; the previous numerical AWG projection is not acceptance.

The sibling supervisor contract passed: tracee and original-parent wait4 CPU
and statuses agreed, and the entire supervisor/sudo life cost was counted.
The next contract uses only labelled, network-disabled containers built from
the existing memory fixture Dockerfile. It verifies host PID, guest PID 1,
starttime and netns before attachment. Controlled exit 0/7, handled SIGTERM,
STOP/CONT and SIGKILL are compared with and without supervision. The last
fixture-operation event precedes the terminal receipt; the fixture rejects
any pending atexit callback and leaves only observer serialization afterwards.
SIGKILL must retain external status/usage and reject missing terminal data.
All image logs, mapping/status/events and raw CPU receipts are preserved.
No Go application is built or run; this is not an AWG transfer acceptance.

The ten PID-1 cases passed. Real fixture modules now import the observer
after their docstrings/future imports but before other fixture imports;
stripping observer insertions still reproduces the original executable AST.
The observer registers its exit callback first, so later fixture exit callbacks
and cleanup finish before the terminal receipt. Pending threads/children or
missing ordering attestation invalidate final accounting.

Each real role registers through the mounted local Unix socket before sampling.
The pure host controller verifies its uniquely owned container, host/guest PID,
starttime, namespaces and argv before starting the exit waiter. Its full life,
Docker queries and all waiter children are externally reaped and charged.
Complete role exit receipts replace the old bounded role totals; overlapping
components are not added again. The original resource-frame denominator and
5% gate remain unchanged. Raw bounded/legacy counters remain for comparison.

A prerequisite three-role container uses those exact APIs, including late
fixture cleanup and STOP/CONT of a non-init child. Kernel-generated ptrace
event stops resume with signal zero; actual delivery signals remain intact.
Only after this prerequisite and all existing contracts pass can the one
successor AWG job run. It retains the first-timeout pre-close capture and
original load/verdict. LuCI and standalone collector repeats stay disabled.

The loaded run 52879445299 passed transmission and recorded full-exit CPU
4.55716%, but never exercised its first-timeout branch. The next isolated
contract runs four synthetic cases: draining, paused reader without the
pre-close hook, the same pause with the hook, and bounded slow reads. Each
uses 32 loopback sockets and 65536 echoed bytes per socket; only stream
zero is delayed. Its echo is split into a completed 8192-byte prefix and a
57344-byte sendall, so existing queued bytes must be distinguished from the
current write without adding payload. Small explicit TCP buffers/MSS are identical across controls
and are synthetic stimuli, not changes to the original AWG fixture.

The unchanged five-second write deadline must fail under a six-second read
pause. Slow reads must still reach that deadline while showing ACK advance
inside the same pending operation. Exact samples require stable cid/op/tuple,
open socket and TCP snapshot entirely within the operation interval. Paused
late ACKs must plateau with queued bytes/zero window; slow-reader late ACKs
must advance. Falsification or missing data fails the contract. Both endpoints
must occur in both raw pre-close namespace dumps before handler close.

The hook-off pause preserves the original failed-write exit for comparison;
post-timeout capture must not turn it green or cause a different client reset.
Extra failure collectors are counted through actual exit, all terminal and
controller receipts retained. Synthetic expected-failure contract success is
not AWG acceptance or historical cause reproduction. CPU fractions are shown
against the unchanged 5% formula without changing the real AWG gate; the
synthetic fixture has no Go daemon and does not certify 320MiB memory behavior.

The successor frontier contract binds each write to cid/op, both tuples and
SO_COOKIE. Two TCP_INFO ACK reads bracket the non-consuming queue ioctl;
races stay intervals. The first exact frontier establishes a byte-counter
origin. Subsequently the original completed-sendall byte ledger must lie
inside the kernel bounds before a new operation is attributable. Unknown
partial writes invalidate subsequent ledgers. Snapshot stability and an
open matching cookie remain mandatory; no payload is stored.

Attribution explicitly distinguishes no ACK progress, advancement confined
to the previous accepted queue, ACKs beyond the current write frontier, and
insufficient data. Partial acceptance is an interval unless both bounds
agree; the client's verified unchanged pattern prefix independently checks
that interval after collection. Pre-close raw records must retain both
endpoint cookies, TCP/skmem and original event ordering. The timeout event
precedes the hook; the extra delay to close is separately reported.

This successor runs the four existing controls with an old-byte prefix and
focused attribution regressions. Real AWG remains disabled until these new
prerequisites are validated. The previous short drain's 22.899% is retained
as a 5% overrun, not padded or admitted. Full process-lifetime accounting,
trace caps and existing limits are unchanged. Synthetic contract success
does not establish a historical cause or replace standard AWG acceptance.

Run 52885669967 validated the socket-bound attribution: the trickle target
had four exact old-queue-only samples, then 41 current-write-acked samples.
Both pause variants had 49 exact no-progress samples. Natural ACK-read
races did not occur in admitted target snapshots; interval/ambiguity handling
passed focused CI regressions. Raw cookies matched all 32 endpoint pairs.
Full CPU of the pause with capture was 5.006872%, so it is NOT admitted at
5%; drain was also over budget at 21.888316%. These synthetic expected-outcome
contracts do not certify real-load cost.

The successor reuses those archived controls and runs one original AWG
scenario after existing CI tests, language checks and the staged-fixture
import regression. prepare_fixture now includes the frontier module; its
copy path previously omitted this new import. No sendall/recv call is split
or otherwise changed in the actual fixture; the AST preservation check
remains mandatory. Unknown beginning frontiers or timeout attribution now
reject diagnostic quality alongside the unchanged CPU and data requirements.

Periodic frames reference the full begin_tcp already present in each row
instead of repeating those counters inside write_frontier. cid/local/peer
also come from that same row, explicitly declared in frame metadata; op and
cookie remain in the frontier. Full anchors and identities survive in
summaries. This removes duplicate serialization rather than moving work or
dropping kernel fields. Saved-trace sizing forecasts are not actual volume
or CPU acceptance; the original 16MiB limit still rejects a long pause.

One new AWG observation seeks late ACKs relative to the CURRENT accepted-byte
frontier before the first handler closes. Old-queue-only progress, current
byte acknowledgement, plateau/queued data and insufficient evidence stay
distinct. The actual run must measure full-exit CPU against the original
resource span and 5% threshold. Non-recurrence cannot identify or repair the
master failure; diagnostic success cannot substitute for standard CI.

The sampler/phase experiment following 52887436523 runs NO AWG, LuCI or
standard CI. It downloads only artifact 18298096234 with fixed size/SHA256
and extracts three saved JSONL files plus the echo summary into private
runner storage. Original bytes are never uploaded again. Five predeclared
alternating pairs compare original json.dumps with one reusable encoder
without cycle checking; only freshly JSON-decoded, acyclic records enter
the candidate. Exact encoded byte hashes, field/conclusion counts, timestamps
and per-role caps must match the original source, not only each other.

Decode, encode and verification CPU are separate; exact per-process wait4
includes imports, all processing and final serialization. The experimental
controller is also externally reaped; subtracting child subsets gives its
self cost without adding children twice. GNU time records the external
launcher's entire inclusive lifetime independently, at its reported precision.
This outer total overlaps controller/worker totals and must not be added to
them. Pure measurement-instrument process overhead is not a loaded AWG cost.

The target 0.408284 CPU-s is checked against every paired encoding AND
full-worker delta; insufficient or variable savings are reported as such,
not made into a contract failure or a passing 5% AWG measurement. Replay
does not reproduce live TCP acquisition, dictionary construction, metadata
flushes, filesystem write latency or scheduling under AWG. No candidate
encoder is selected by the live observer on this evidence alone.

The same CI audits all 14 original closing-state omissions without replacing
a latest operation with an earlier accepted one. Two own loopback socket
workers retain exit 0 and intentional timeout exit 7, actual pending-window
snapshots, counter/cookie/peer records, partial verified prefix and subsequent
CLOSE_WAIT rejection. Forced ACK races, cookie/op mismatches, unstable and
missing beginnings must remain insufficient data. These are bounded new
phase checks, not another AWG transfer or historical failure reproduction.

The next isolated experiment profiles the real sampling_loop/sample/metadata/
write_frame entry points on 32 owned loopback sockets and 32 read-pending
threads. There is no recorded metadata reconstruction and no AWG. Three
predeclared off/on pairs take 200 real frames with the original 0.1s wait.
The encoder candidate from replay is NOT installed; it saved too little.

Only experimental workers install temporary phase wrappers. They separate
tcp_info, sched, row projection/stability, metadata, CPU.snapshot, original
JSON encoding and flush/write. Exclusive intervals subtract entire nested
wrapper intervals; inclusive parents are not added to children. Entry CPU
minus named exclusive phases is explicit unattributed/meter residual.
Meter bookkeeping estimates and identical no-op calibration run alongside
full-worker/entry off-on deltas; none is subtracted from whole-life wait4.
Every worker and controller is reaped through exit. GNU time independently
encloses the launcher and overlaps inner usage at coarser precision.

Active frames require all 32 expected streams, cookies, stable ESTABLISHED
states, counters and original data keys. Current operations are real blocked
reads after a verified 16-byte synthetic echo; old completed writes are not
substituted for those reads. After peer EOF/close, all owned threads finish
and sample must return no closed rows. Full output consists only of safe
synthetic counters, phase results and receipts, never traffic contents.

Fresh clocks/cookies/sched counters cannot be byte-identical between arms.
Field structure, known byte semantics and counts must agree; raw volumes
and interval distributions remain separate measurable effects. The 16MiB
cap still invalidates incomplete evidence. This stand does not profile
namespace-collector children, real AWG contention or pending-write classify
frequency, and stage cost is neither achievable saving nor 5% acceptance.

Run 52893292167 preserved 32 connections and measured phases, but the
write/flush wrapper targeted observer.open while the real stream uses
Path.open. Its 82 I/O calls covered metadata only; stream I/O remained in
residual/full CPU. The corrected profiler wraps only Path.open JSONL streams
and requires all 323 write/flush/close/metadata calls. No prior result is
relabeled complete for that dedicated phase.

Its largest exclusive phase was sched (median 0.126905071 CPU-s for 6400
reads). A new isolated arm reuses owned schedstat descriptors with pread at
offset zero while the exact registered Thread objects live. Fresh-path
monotone brackets before/after the window verify all 32 handles. Closed
descriptors, foreign/missing TIDs and dead threads must return no data, and
all descriptors close before worker exit. Setup and verification costs stay
in full wait4 CPU. This is not installed in the live observer.

Three triples rotate original off, corrected profile on and unprofiled cached
sched. Each arm retains 200 frames/32 connections, data shape, byte semantics
and closed-socket exclusion. Original-versus-cached actual full CPU savings
are separate from profiling overhead and phase cost. Neither a measured
stage cost nor a scaled forecast establishes 0.408284 savings or loaded
AWG admission. No AWG, LuCI, standard CI or old encoder replay is enabled.

Run 52894474450 proved 323 I/O calls and three paired cached-sched savings,
but cached-worker results retained only the count of 64 path checks. Their
raw brackets and negative return values were not archived. One follow-up
off/cached pair fills this audit gap, without repeating the on-arm profiling.
It retains owner PID/TID/starttime/FD, open/reopen/close records, every
fresh-path low/cached/high triple, and actual foreign/missing/closed/dead
returns. Logging and extra identity checks stay inside full worker CPU.
The old three-pair effect is not silently reused as a new measured saving.
Same-process Thread ownership remains the scope; cross-process daemon
threads and loaded AWG integration are not certified. No live cache or new
AWG run is enabled.

Run 52895886954 retained raw ownership/path brackets successfully. One
evidence pair saved 0.097935 CPU-s including logging, distinct from the prior
three-pair median 0.122814; neither reaches 0.408284. Same-process scaling
alone is insufficient. The remaining resource-role task reads are foreign
processes, which this Thread-based adapter explicitly does not support.

A minimal isolated kernel contract next holds 32 schedstat descriptors from
one owned child. It records live fresh-path brackets, half-thread exit while
the process lives, then full process exit. Dead/closed results are NEVER
admitted, even if the kernel returns bytes. This establishes raw lifetime
behavior on the CI kernel before proposing a foreign-cache liveness guard
or performance experiment. It neither forces PID reuse nor proves all
kernels or real AWG applicability. Exact wait4 includes the parent worker
and reaped child; GNU time outside overlaps. No prior profiling, encoder
replay, AWG or LuCI workload repeats.

The owned foreign lifetime contract 52896893390 observed ESRCH for all
16 exited tasks while the process lived and all 32 tasks after process exit;
no stale values were admitted. It did not force PID reuse or certify all
kernels. The next isolated comparison uses three alternating original/cached
pairs with fixed, barrier-controlled own and foreign cohorts, 32 threads each.

Each arm issues exactly 17831 own and 11784 foreign sched reads over 558
passes with the same 0.1s wait. Counts, call schedule, counter fields and
monotonicity must agree; raw owner identities and path brackets are retained.
Only known registered foreign TIDs may use held FDs. Missing/dead tasks
invalidate readings; after half/full child exit they must return no data.
Identity registration, descriptor open/close, own-thread checks, fresh-path
validation, failures, logging and child lifecycle all remain in full wait4.
Worker inclusive already includes its reaped child; controller inclusive
already includes workers. GNU time outside overlaps, at coarser precision.

This is a fixed cohort acquisition experiment, not dynamic Go-thread churn,
a live observer deployment, standard CI or AWG. Joint savings are measured
in one setup rather than summed from prior stand forecasts. Even a target
met here would need integration/quality evidence before loaded acceptance.
No encoder candidate or original sampler/gate is changed.

### Source-scale own-thread sampler follow-up

`KEENPROXY_SCHED_SCALE=1` selects three alternating off/cached pairs in the
existing real sampler fixture: two separate processes with 279 frames and 32 live socket handlers each, 17,856
own sched reads, normal 0.1-second waits and unchanged data admission. This
is 25 more reads than the historical 17,831; it is not an exact replay or a
new AWG denominator. Phase wrappers remain disabled in both arms. Full
wait4 includes setup, validation, descriptor closure and final serialization.
Each process keeps its original synthetic peer deadline and join bound.
Original AWG I/O deadlines are untouched. The 16 MiB trace cap remains
per process; one 558-frame trace would exceed it, so it is not selected.
Both process lifetimes, preparation and closure are included in each arm.

The combined fixed-cohort test showed a useful adapter saving but bypassed
the real sampling loop. This follow-up tests that missing integration cost
for own thread objects only. Foreign task discovery and reads are unchanged,
and the foreign cache remains experimental pending dynamic membership and
identity evidence. Neither this experiment nor a passing budget projection
certifies AWG, reproduces a timeout, or replaces standard CI.

### Dynamic owned-child membership admission

`dynamic_sched.py` exercises only its directly forked child: 32 live worker
threads, 16 retired, 16 added, then another half retirement and replacement.
The main task is included. Each epoch has five normal 0.1-second waits.
Kernel task discovery, starttime before/after, fresh-path brackets and raw
FD syscall outcomes are retained; closed, retired and exited handles cannot
be admitted. All discovery/validation/open/close/serialization costs remain
in full parent wait4, including the child's CPU as a subset. Missing or
unstable live data fails; process-exit completeness is explicitly false.

Membership changes are barrier-controlled. This does not force numeric ID
reuse or exit during pread and is not a cheap refresh implementation: full
identity checks are intentional and charged. No dynamic cache is installed
in the working observer. It closes a membership evidence gap before any
performance comparison or AWG attempt; it is not a savings/budget claim.

### Joint real sampler and dynamic resource cost

`dynamic_cost.py` compares AB/BA pairs, each arm containing two real
279-frame own-socket workers (17,856 own reads) and one real resource
sampling loop (424 frames, 11,784 sampling reads). Dynamic child membership
is 33/17/33/17/33 including its main task over 95/69/95/69/96 frames.
All final checkpoint reads remain charged in full CPU beyond these counts.
No previous experiment's saving is added. Full controller wait4 contains
all workers and their reaped fixture/collector children as subsets.

Only this experiment enters a fresh owned network namespace with loopback.
The resource path keeps normal cgroup, task discovery, TCP namespace capture,
0.1s/0.2s scheduling, metadata, CPU accounting and serialization. Its TCP
namespace is empty, so this cannot predict loaded collector cost. Own socket
workers retain the existing byte/cookie/closure checks and 16 MiB per trace.
The candidate's discovery and identity validation are charged; raw retired
FD probes and closure receipts survive. Membership is barrier-controlled,
not a forced exit during pread or a numeric-ID reuse proof. No candidate
is installed in the working observer; no AWG or application run occurs.

### Resource parent phases and final checkpoint

`resource_profile.py` runs two reverse-order quartets of baseline/cached
resource workers with counters disabled/enabled. Each uses the original
424-frame schedule, 11,784 periodic task reads and 33 final checkpoint
reads, dynamic child barriers, real namespace capture and 16 MiB cap.
No own socket workload, AWG or application is repeated in this profile.

Thread CPU phases distinguish traversal (including lazy iterator consumption),
starttime paths, registration/refresh, sched dispatch and nested raw reads,
resource row work, encoding, write/flush, metadata, CPU.snapshot, namespace
parent and descriptor/collector closing. Entire nested wrapper intervals,
including their meters, are removed from parent exclusive intervals.
Inclusive parent/child timings must not be summed. `periodic`, `checkpoint`
and `lifetime` scopes remain separate; entry/resource-row exclusive work
and full-process remainder are retained rather than attributed by guess.
Checkpoint sched dispatch should contain exactly 33 reads; cached raw-read
calls are nested below it and are not another 33 task observations.

Both arms retain common validation. Registration only moves unchanged
experimental statements into a callable for profiling. Disabled controls
quantify meter and traversal-materialization effects in full process CPU;
negative/noisy differences remain results. Final phase-receipt serialization
occurs after restoring wrappers, inside external wait4, as unassigned tail.
All worker, fixture, collector and controller receipts remain nested subsets;
GNU time overlaps. Phase cost cannot be treated as achievable savings or
added to prior experiments, and empty namespace TCP is not loaded AWG.

### Held stat-FD acquisition comparison

`statfd_cost.py` compares two reverse-order trios: original resource reads,
sched-FD cache with path-based starttime validation, and the same cache
with held stat-FD pread for the first identity check. Counters stay disabled
in all arms. Every frame STILL independently reads fresh starttimes by path
after collection and checks them against registration and the held values.
Discovery, missing-task rejection, process identity check, 11,784 periodic
and 33 final task reads, lifecycle barriers and trace cap remain unchanged.
No stat-FD cache is installed in the working observer.

New stat descriptors are bound with a fresh path value at registration and
validated before admission. Raw outcomes on retirement and process exit
remain unadmitted regardless of returned bytes; every stat close retains
an immediate EBADF probe. Empty/truncated/unparseable stat reads fail.
All 65 stat opens/closes, independent validation, richer proof serialization
and worker/controller/child lifetimes remain in full external wait4.
The experiment tests measured starttime acquisition overhead; phase cost
is not presumed savings, and no historical gains are added. Numeric ID
reuse/read-exit races and loaded TCP remain unproven; this is not AWG.

### Joint stat-FD integration cost and identity order

`KEENPROXY_JOINT_STATFD=1` selects the held stat-FD resource variant only
in the cached arm of the existing joint AB/BA cost experiment. Each arm
contains two real own-socket samplers (17,856 own reads) and one real
dynamic resource sampler (11,784 periodic plus 33 final reads). Full
controller/worker/child lifetimes are compared directly; no historic
own/resource gains are summed. This remains an isolated synthetic test,
with empty resource TCP namespace, not an AWG acceptance run.

Resource proof now retains refresh start/end and independent fresh-path
identity read start/end. CI checks refresh ends before the original sample
starts and fresh-path validation begins after that sample finishes, for
every periodic and final checkpoint. Held and fresh starttimes must agree.
New markers and all richer proof serialization stay in full measured CPU.
The working observer, original I/O, frequency and 16 MiB limits are unchanged.

### Held-stat resource parent profile

`KEENPROXY_PROFILE_STATFD=1` selects held-stat resource workers in the
cached arm of the existing resource-only profiler. Two reverse-order
quartets compare baseline/candidate with meters off/on. No joint, own
socket, AWG or application workload is repeated.

Separate exclusive phases retain held stat-FD raw reads, sched dispatch
and nested raw reads, refresh/registration, discovery, and the independent
fresh path check AFTER each original sample. `fresh_path_stat` contains
its actual path reads; `fresh_path_map` contains only mapping work after
removing nested read/meter intervals. Other starttime reads (process and
registration) remain distinct. Periodic, checkpoint and lifetime scopes
retain serialization/write, metadata/CPU.snapshot, namespace parent,
closure and residuals. No inclusive scope is summed with its children.

Raw refresh/sample/fresh-read chronology, 11,784 periodic plus 33 final
reads, all descriptor lifetimes, fields, cadence and caps are unchanged.
The tiny fresh-check extraction is common to controls; wrappers and phase
receipt serialization remain charged in full wait4. On/off differences
measure perturbation and variability, not a deduction to declare a gain.
Empty namespace and barrier membership do not prove loaded AWG behavior.

### Equivalent fresh path acquisition comparison

`KEENPROXY_FRESH_RAW_COMPARE=1` selects two reverse-order unmetered trios:
baseline, held-stat resource candidate, and that candidate with fresh path
identity acquired via open/pread/close instead of Path.read_text. Each
post-capture check STILL opens the owned child's current stat path anew.
Its FD must differ from all held sched/stat FDs. The existing validated
byte parser reads the same starttime field; empty/truncated/error data fails.

Every result must equal registration and the before-sample held identity.
All 11,784 periodic plus 33 final fresh opens/reads/closes are counted per
proof and through exit, with original chronology and descriptor cleanup.
No path check is skipped, sampled less often, moved before capture or
replaced by the cached FD. Extra proof serialization stays in whole wait4.
The comparison measures whether a profiled acquisition cost is removable;
no phase cost or historical gain is counted as demonstrated saving.
No AWG, joint or application workload runs in this resource-only test.

### Direct joint fresh-reader comparison

`KEENPROXY_JOINT_FRESHRAW=1` together with `KEENPROXY_JOINT_STATFD=1`
selects the verified new fresh-path reader only for the candidate resource
worker in the joint AB/BA stand. Each arm retains two 279-frame own socket
workers (17,856 own reads) and one 424-frame dynamic resource worker
(11,784 periodic plus 33 final reads), raw identity chronology, all held
FD evidence and per-group fresh open/read/close counts totalling 11,817.
Complete external worker/controller CPU contains every probe and output.

This directly measures the combined candidate; separate historical own and
resource savings are never summed. Phase counters are disabled. Working
observer/application, original I/O, cadence, caps and standard criteria are
unchanged. Empty resource TCP and controlled membership do not certify
AWG, numeric ID reuse or a read/exit race. No application workload runs.

### Prepared selected-adapter integration before AWG

`prepare_fixture(..., selected=True)` stages a byte-identical base observer
under `observer_base.py` and a separate selected `ci_observer` adapter.
Default fixture preparation and the working observer remain unchanged.
The selected wrapper verifies a prepared-file manifest and retains loaded
base/adapter hashes. It installs own-thread-object caches, held sched/stat
FDs for actual registered daemon/server child PIDs, and fresh per-sample
path open/pread/close validation after capture. Missing/changed identity
is unadmitted, never substituted with old data. All adapter setup, callback,
sampling, cleanup and serialization work belongs to observer CPU scopes
and the existing external terminal/controller accounting.

`selected_contract.py` exercises the existing drain, pause-nohook, pause
and trickle 32-stream cases through that prepared path. Only the worker's
observer import changes; sendall/recv calls, prefix/current byte ledger,
timeouts and original status remain unchanged. The original fixtures are
AST-checked by normal prepare_fixture and no original AWG scenario runs.
Normal completion, pending-write observations and the original artificial
timeout-before-close retain both namespace socket sides/cookies/queues.
Echo receipts keep latest_attempted and last_active separately with operation,
byte frontier, task/FD identity and timestamps. A previous active write
never replaces a later attempt, and closed events are never eligible.

Derived classifier negative controls explicitly label modified timestamps/
states; they are not claimed as raw network events. They reject unstable,
closed, cookie-changed and different-operation inputs, with a non-vacuous
positive control and an old-queue-only example. Raw backpressure chronology
and ACK/queue assertions remain the original checks. All descriptor close
receipts, prepared hashes, statuses and per-case full external CPU remain.
Any incomplete selected identity causes this contract to fail. The 5%
result is retained separately; short synthetic controls can exceed it and
are never AWG acceptance. No gate or denominator is relaxed.

The synthetic client reports its close boundary before the existing socket
close, on success and read failure. The selected contract requires all 32
individual receipts before the corresponding closes and rejects later frames
that resample those sockets as active. Fresh-identity gaps during resource
thread exits still fail collection; a close receipt never fills such a gap.

Selected sidecars retain each completed frame's post-sample stat read's PID/TID,
FD, time bracket, byte count, parsed starttime or failing stage/errno, and
close outcome. The original schedstat value survives before invalidation.
These are syscall receipts, not an inference that a task exited or an extra
poll. An open/pread/parse/close failure never becomes complete observation;
the existing strict identity gate still fails. Trace fields, frequency and
the one-open/one-read/one-close identity validation path remain unchanged.

### Mandatory host-prefix feasibility probe

`host_prefix_probe.py` runs one original-control drain and one prefix drain,
using the identical prepared 32-stream socket fixture. The control host code
comes byte-for-byte from 8c919042. The candidate freezes its Python bootstrap,
Docker Unix API queries and actual three-role PID mapping before loading a
backend. Three original exit tracers remain as fully charged measurement
apparatus; the future shared-tracer backend is not implemented by this probe.

The cold-process initialization counter and disjoint actual registration
intervals are a lower bound only for a future backend retaining this exact
Python prefix. It is not a bound on a different native bootstrap. Full host,
role, helper, verification and exit costs remain in external wait4. The
prefix is never added to enclosing CPU again, and apparatus costs are not
subtracted for acceptance. Invalid identity/field/CPU evidence fails the probe.

The actual retained remainder and unchanged denominator formula are reported
per trial. The historical 0.052047923 CPU-second replacement allowance applies
only with its historical remainder; a cheap prefix proves no joint-runtime
feasibility. The only positive decision this prefix can support is refutation
of its fixed implementation under the explicitly reported remainder condition.


## Isolated multiwrite timeout binding

The successor to `df208af9` runs only the existing `pause-nohook` owned-socket
case. Its I/O body, 32 connections, completed 8192-byte prefix, later 57344-byte
write, five-second timeout, peer delay and immediate close sequence are unchanged.
Only the selected adapter receives explicit exact/timeout-binding opt-ins.
Each write begin and timeout retains a distinct TCP bracket and a fresh task-path
read after that capture. Held descriptors retain their producer identity and
retirement receipts; temporary fresh-read descriptors have a separate lifetime.
The original single-write exactly-32 binding gate is unchanged. This separate
case requires 33 begins and one timeout, not one operation per connection.

The probe saves raw receipts before derived previous/foreign/closed/unstable/
missing/stale controls. Narrow binding, original-case, coverage and full quality
results remain separate. A CPU or identity failure does not discard other
measurements. The same selected quality gate runs with its original final
coverage requirement; the saved 18/32 and historical failures are replayed
separately even when the new experiment fails. No old workload is repeated.

Runtime role CPU includes callback binding, fresh reads, sampler, collector
children, shutdown and terminal serialization through external wait4. The full
experimental controller is then externally waited through exit; its inclusive
CPU replaces its nested host-controller usage before the two disjoint amounts
are added. This additionally charges preparation, Docker CLI and verification
work. The outer CI launcher and final offline report have separate GNU time
records and are not substituted for observer CPU. Missing resource-frame span
or exit receipts leaves admission unavailable or false. The original two-core
actual resource-frame denominator and 5% limit remain unchanged.

This is a bounded attribution experiment, not an AWG acceptance claim. The real
workload contains many write operations on each connection. Retaining a full
current-format binding per write at that scale can exceed the unchanged 16 MiB
cap; no clipping, eviction or replacement by an earlier operation is admitted.
A bounded passing case would not establish a safe full-workload retention design
or remove independent task-exit races and sequential-capture limitations.


## Saved-data immutable journal feasibility

The successor to `0da38b63` executes only pure format and terminal-accounting
contracts, then processes the verified 52942029524 archives. It creates no TCP
fixture, proc samples or new observation window. [KPJ1](immutable-journal.md)
defines the self-contained format, strict reference/source validation, measured
mandatory subset and conditional falsification rule. No codec is installed in
the collector. Exact 34-binding/seven-refusal and full CPU-failure decisions,
18/32 coverage refusal and the four saved historical cases remain required.
A green format experiment is not admission of the source diagnostics or AWG;
full-scale size and whole live replacement cost remain explicitly unmeasured.

## Prepared container entry, without traffic

The selected diagnostic container explicitly receives
`KEENPROXY_EXACT_BINDING=1` and `KEENPROXY_TIMEOUT_BINDING=1` alongside the
existing control mount. Original/default explicitly receives zero for both;
parent environment values cannot opt it into selected. The prepared stress
entry validates these settings before workload execution and rejects missing
or wrong values without fallback. The working observer and master fixture are
unchanged; the overlay still proves the original executable AST after removal
of diagnostic calls.

`run_awg.py --prepare-only --container-entry-only` stages an entry-only contract
without running the container or workload. The CI-only `container_entry_probe.py`
then executes the actual staged `run_candidate_only` shell function through
Docker creation, its original limit verification, and Docker start. It stops
before workload-result interpretation. The in-container entry contract exits
before stress execution even for missing flags. Its bounded test barrier only
allows the owned external exit waiter to attach; it is not an observer window.
The probe never contains a second Docker create command that sets the flags.

Entry receipts retain only the three relevant settings, exact imports/hashes,
PID/namespace ownership, isolation and external wait4 records. Baseline omission,
individual missing/wrong flags and a damaged selected import stay refused.
The separate reference-format fixture calls the prepared producer and real
gather/reader, and is explicitly derived data, not a live timeout or ACK proof.
This check supplies no resource-frame denominator or 5% admission. Historical
ENOENT, frontier, CPU and master-timeout failures remain unchanged.

## Complete diagnostic launcher boundary

The no-traffic entry probe's old controller wait4 did not include its outer
Python launcher's own normalization and report tail. The live native probe
had the same split. The real AWG launcher also prepared and gathered evidence
outside the pure host observer controller. Those totals are not reconstructed
retroactively.

`launcher_boundary` now places one independent exact-PID wait4 outside the
existing AWG/native diagnostic launcher. Preparation, collection orchestration,
analysis, old normalization, report writing and shutdown remain inside the
measured child. A PID/starttime-bound settlement record requires one thread and
no live children. Missing, conflicting, duplicate or unsettled receipts cannot
produce complete admission. The independent parent only waits, validates the
small receipt, resolves the final counter and writes its three measurement
files; this fixed external measuring overhead remains outside. It does not
move collection or analysis there or create another meter for itself.
Its standalone CLI imports only measurement support, then execs the actual
diagnostic script as its measured child. It does not first import the AWG or
native diagnostic program into the measuring parent. Direct workload launch
without that external entry is refused; preparation-only helpers remain direct.
The excluded AWG job and its command remain unchanged in this no-traffic step;
updating a future authorized workload caller is a separate publication decision.

If B already includes covered host child H and separately reconciled tracees,
L is the complete launcher's inclusive wait4. Only a source-reviewed, exact
PID/starttime-bound, disjoint non-diagnostic child can be excluded as W. A name
such as `make memory-stress` does not prove that boundary: the real runner
copies the prepared diagnostic overlay inside that tree. The earlier claim
that all AWG W was non-diagnostic was incorrect. Its raw counter is retained
as mixed, with no exact diagnostic total or positive admission. Native uses
W=0 and its existing whole experiment controller as H. Nested preparation
uses no additional meter.
The prepared container entry's own diagnostic setup replaces the initial
observer import span with an enclosing span, without summing the overlap.
The working observer source, network I/O, timeouts and closes are unchanged.

`launcher-wait4.json`, `launcher-sealed.json` and `launcher-measurement.json`
are the final lifetime evidence. Earlier reports explicitly pending launcher
exit are not the final full-cost gate. Nonzero original exits are preserved;
an original zero may still be refused for incomplete lifetime evidence or the
unchanged 5%/(two cores times actual resource-frame interval) criterion.
GNU time is separate. A preparation or bounded test has no resource window and
does not establish AWG admission.

The CI-only launcher probe checks actual post-controller CPU/serialization,
exit0 and exit7, a real live child that remains refused after cleanup, and
derived missing/conflicting data. It uses two small owned network-none Python
containers to check separately supervised tracees and ordinary nested host
children; it never repeats the nine-entry matrix or starts AWG traffic.

## Mixed preparation and external handoff accounting

For proven pure exclusions P, the known accounted scope is B + L - H - P.
Mixed child M remains inside that scope. Without separately timed phases,
its diagnostic contribution is unknown in [0, M]; the diagnostic lower bound
subtracts M, while the upper bound retains it. Neither is an exact share.
Raw L, H, M and P receipts, generations, statuses and lifetimes remain saved.
`observer_cpu_ns` and the fraction remain null when classification is incomplete.

The runner's ownership-handoff Python container walks both output trees after
the workload exits. Its host Docker CLI is inside make; its actual container
process is outside that host tree. Diagnostic records require this handoff,
so it cannot be silently excluded. A separately supervised diagnostic handoff
adds T - N, where T is exact tracee exit wait4 and N is the tracer's measured
reaped-child counter already enclosed by H/L. The tracer/CLI's own CPU stays
included. Missing, duplicate, overlapping, foreign, signalled or contradictory
receipts prevent completeness. If an external requirement is missing, even the
global upper bound is unknown; only the known scope and lower bound are shown.
The current AWG path records this handoff as unmeasured and remains ineligible.
The excluded AWG job, its command and its guard remain unchanged.

The CI-only `mixed_cost_probe.py` replaces the previous broad launcher probe.
It copies a real prepared selected overlay in one child of a modeled make
process, and runs ordinary work in another. No actual make workload executes.
The original whole-tree subtraction is reported as a derived old formula and
refused by the shared current reconciler. A clean source-reviewed pure-work
case gives complete measurement, not workload admission. Both cases run the
frozen ownership-handoff helper on diagnostic-only fixture outputs inside
owned, read-only, network-none 128 MiB containers. Attachment barriers exist
only in the test. Mixed real output trees are not classified by filenames.
Twelve derived corruption cases retain their inputs and separate refusal reasons.
An additional derived mixed-handoff case preserves its measured bound without
claiming an exact share. Tracees already normalized in B cannot be added again
without proof of disjointness. The following identity contract supplies that
proof only for complete producer evidence.
No resource window, ACK or 5% result is created from this control. GNU time and
test/image orchestration remain separate from the enclosed diagnostic scope.

## Nonempty normalization identity contract

`final_accounting` now retains the raw role mapping, independent trace wait4,
terminal receipt and host-produced identity binding alongside its CPU summary.
One invocation binds run/attempt/source SHA, producer file hashes, host boot ID,
host PID namespace and the externally waited controller PID/starttime. The
actual host controller captures each tracee, tracer, covered waiter and its
owned child identities before registration is acknowledged. The existing exit
tracer supplies independent host-coordinate identity snapshots. No sampler,
working observer or application I/O changes are introduced.

The common outer reconciler validates the complete fixed echo/client/resources
membership, mappings, generations, container/owner/image, namespace and lifetime
evidence, CPU normalization and host-child enclosure before accepting a nonempty
B inventory. It checks the external helper against that inventory, its separate
container and invocation. Only one disjoint T-N is added; the tracer/waiter cost
already enclosed by H/L is retained once. Names, a single PID, missing metadata
or clearing summaries cannot establish disjointness. An explicitly host-only B
must equal its covered host counters and contain no normalized-role summary.

Role-owned observer child receipts from the earlier producer lack host-coordinate
generations. Without a live binding they remain incomplete; guest PIDs are never
imputed as host identities. Full workload attribution remains
blocked when those descendants, mixed make phases or real handoff evidence are
unresolved. Earlier arithmetic is retained as raw/preliminary evidence, not a
new final admission. No old receipt is repaired by a later read.

The single CI-only `normalization_identity_probe.py` uses the original verified
53011742782 artifact solely as saved/derived evidence of the old issue and
retained mixed/missing-handoff bounds. It does not combine that runner with the
new one. A new bounded no-traffic case creates three own processes in one owned
network-none container and a separate handoff while those processes are alive.
The real host registration, terminal normalization, final_accounting, set_scope
and outer exact wait4 form the positive producer-to-consumer path. The preceding
version had no observer-owned role children; workload child roles were all three mapped
roots and their reaped usage is normalized without double addition. No existing
network scenario or container-entry matrix is repeated.

Derived controls preserve inputs and specific failures for absent/empty membership,
duplicates, overlaps, source/owner/namespace mismatch, missing descendant or
tracer identity, changed CPU, missing handoff and isolated starttime changes
with the same PID. They are not new kernel events. Case setup, post-controller
serialization and exit remain inside the measured launcher; image/test fixture
setup and the fixed external meter remain declared test instrumentation. GNU
time is separate. There is no resource-frame window, 5% result, timeout, ACK or
AWG attribution in this control. The excluded AWG command and guard are unchanged.

## Live namespace collector child binding

The selected namespace collector requests a host binding after its first real
capture, while its actual persistent child remains alive awaiting stdin. The
existing host control channel resolves the registered role owner, enumerates
that owner's task children once, and matches guest PID/starttime to a host
PID/starttime. Parent generation, UID, PID namespace, actual target network
namespace and invocation are retained. Binding failure remains an error with
no retry-to-success. No wait or tracer for the child is added: Accounting and
Collector.close still own its single final wait4.

The identity binding travels in the role's existing ledger snapshot and terminal
receipt. Normalization adds its wait4 CPU once to scoped role CPU and the final
role tail; the parent's inclusive exit usage already contains the child and is
not added again. Absent, contradictory, repeated or overlapping child membership
cannot yield a complete exact CPU. Default/original does not opt into the new
binding. Selected staging includes the identity module and its manifest hash;
observer.py and application I/O remain unchanged.

The preceding no-traffic control verified one actual optimized Collector in its
parent's own network namespace. Its evidence remains limited to that case.
The current joint producer/consumer control matches observer.namespace_tcp's
one persistent Collector per target PID on a shared CPU ledger. The fixture's
client role creates its own network namespace with unshare, charging setup to
its ledger. Echo owns two actual Collector children targeting echo and client;
the second performs nsenter into that distinct, owned network namespace.
The network-none container and its existing privileges are unchanged. No host
network namespace, TCP workload or additional namespace-holder process is used.

The echo fixture imports the unchanged observer before exit callbacks, uses
its actual namespace_tcp cache and CPU ledger, and retains its original
terminal callback. It configures only the fixture role/output, without starting
the sampler. The first calls lazily create the two collectors in target order;
the next call per target reuses its persistent child. Each makes two real
inet_diag captures; native dump completion remains distinct from the wrapper's
later completion. Sequence numbers, target inode and guest/host generations
are retained. The existing producer
census also saves its raw live owner-child records, without another poll or
wait owner. The second binding's census proves both children still live before
release/close. Original receipts, independent producer files, role snapshots,
final_accounting and external reconciliation include each nonzero child wait4
once, without adding inclusive parent counters twice. Client namespace setup,
controller work, terminal tails and the separate ownership handoff remain in
their original accounting scopes; raw counters and discrepancies are preserved.

The earlier 21 identity and seven child-derived refusals remain. Six additional
derived controls remove the second exit or producer record, duplicate it, cross
the two real child identities or requested target namespaces, or overlap the
second child with handoff. Reordering valid bindings remains accepted because
identity, not list position, defines membership. These are derivative controls,
not kernel events. The working observer, its close/wait order, server I/O and
excluded AWG command/guard are unchanged. No test wall duration supplies a
resource window or 5% result. This control does not establish a real timeout,
fresh per-operation socket proof, ACK progress, loaded make purity or a real
loaded handoff measurement. Historical live completeness/CPU failures remain.

## Real selected make preparation prefix

`make_prefix_probe.py` runs one original `make memory-stress` recipe only in a
disposable selected source copy. It pins the master Makefile and driver bytes,
uses the real selected prepare-only entry, verifies its manifest and command,
and physically discards the driver after its original fixture-copy command.
The normal Makefile, memory driver, observer, default/original preparation and
disabled AWG command/guard remain unchanged. No application build, workload
container or traffic follows this prefix, even if the mode is absent or wrong.
Missing/incorrect mode, source, recipe, markers or prepared hashes refuse before
make; the stopped shell also requires the explicit mode before native setup.

The stopped copy retains the original executed preparation prefix, ownership
checks, exit traps and cleanup. It removes the unreachable ownership-helper
body instead of extracting or launching a helper. The original no-dirty cleanup
return remains, while unexpected dirty evidence refuses handoff. No lifecycle
flags are fabricated. Original copy failures/statuses remain failures. On success,
the original copy is bracketed by direct shell `times` counters, followed only
by a diagnostic stop record and exit. Its actual output is preserved by rename,
not a second copy exercise. Original and added files are compared by bytes/hash.

All new producer validation and serialization run inside the original external
launcher measurement. Owned children have their own pre-exec identity and an
independent live parent capture before exec, the real executable/argv and one
final wait4. A stop helper captures the still-live native shell and make ancestry
after the real copy. The complete make tree W is already within L and remains
mixed. Shell-counter deltas retain their reported precision; exact copy CPU is
unknown, not imputed from file size or a zero rounded delta. Nested setup,
recording and wait4 costs are never added twice.

Direct missing/wrong-mode shell controls refuse without native setup. Derived
source/marker/command, missing/late/generation/namespace and overlap controls
retain their specific refusals without editing the actual successful records.
The expected original prefix exit is zero; the common external measurement
retains incomplete mixed classification, null exact diagnostic CPU and negative
admission. Its exit 1 remains in the measurement while the bounded verification
may pass. There is no resource window or 5% result, and no claim to settle full
handoff, gather-error handling, nonzero role normalization, ACK or master cause.
