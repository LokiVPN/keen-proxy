# Pre-error evidence: independent consumer and no-load build verification

This isolated overlay is for `test/awg-preerror-state`, based on
`6c52e7e18249f5af9bce028cf55bc4f546c4c1bd`. It is not a default observer,
release gate, runtime fix or permission to repeat a workload.

`prepare.py` checks hosted-CI repository/event/ref/attempt, the exact predecessor,
source ancestry and an allowlist of added diagnostic files. It stages a frozen
checkout, checks the original executable Python AST after erasing only its
hooks, preserves the shell-driver hash and uses a private Go overlay for both
binaries. Installed modules, dependency pins and default sources stay intact.

`native.py` journals real I/O intent/outcome, the observed call interval,
full-write frontiers and independent final operation counts. Original returns
and exceptions are preserved. It records fresh process/thread/socket identity,
owned TCP_INFO/SIOCOUTQ and first-256-byte pattern hashes without saving payload.
Files have exclusive creation, a 16 MiB limit and explicit overflow. Connections
and journals are bounded; an unavailable proof is an error, not a late substitute.

`endpoint.go.in` adds test-build-only fresh locked endpoint views at 200 ms,
retained endpoint generations, pattern hashes, TCP sequence/window/queue fields
and capture intervals. It does not call an old packet-probe cache a fresh sample.
Frame, endpoint and byte limits reject overflow.

`consume.py` reads the fixed artifact names or accepts decoded records through
its normal functions. It verifies all 32 streams, 64 native generations and
both proxy generations using independent client port/payload-verification data,
full pattern hashes, socket identities, unique endpoint mappings and overlapping
live capture intervals. It reconciles every read/write intent and outcome with
the independent terminal counts, rejects missing middle/tail and duplicate
records, checks each completed-byte frontier, and joins original fixture timeout
events one-to-one to actual TimeoutError outcomes. A successful run creates no
timeout. Samples after the error observation or straddling it are excluded;
ACK of an older queue is not current-write progress. Gaps remain unknown.

`meter.py` owns a command from before exec through final kernel wait4, and waits
for adopted descendants. Reaped descendants are already inside their parent's
counter; separately adopted children are not, so they are added once. A missing
adopted-generation proof remains explicit. Raw status and nonzero exit survive.
The entire covered tree can be used as a mixed conservative upper bound; genuine
workload is never subtracted without evidence or relabeled as pure observation.

## One isolated CI observation after prechecks

The single `preerror-state.yml` job first runs contract regressions, executable
AST preservation and language checks, then compiles both real prepared
components and checks build-info and linked symbols. It then runs the unchanged
`test/memory/run.sh --stress` exactly once with the prepared fixture and the
same test-build replacements. A precheck failure stops before any workload.
The previous excluded job, command and guard are untouched.

Go forbids overlays beneath GOMODCACHE. Preparation therefore copies the exact
checksum-verified modules into this run's private directory and supplies an
auxiliary modfile and overlay. Frozen/default go.mod/go.sum and installed module
sources are unchanged. Provenance distinguishes the source revision/checksum
from the local diagnostic replacement recorded by build-info.

An added PID-1 waiter encloses the original main worker through its last
reaped descendant; original status survives. This inclusive mixed counter
covers embedded Go/runtime costs and sampler termination without adding child
receipts twice. The owner self counter through that wait is a separate mixed
upper bound. Parent serialization after the last wait is post-runtime work.
The original I/O still executes in the worker; no stimulus, limit or timeout
is weakened. The wrapper itself is observation work, not a new resource window.

The observation denominator remains two cores times the actual first-to-last
resource-frame span. Resource frames run at 100 ms inside the original body;
original memory sampling remains 200 ms. Native TCP and Go views run at 200 ms.
No cleanup, upload or artificial interval extends that denominator. Accounting
separates a provable under-window lower bound, container mixed upper bound and
host command-tree costs; nested host driver receipts are not added again.
The known command trees and post-runtime finalization/upload are reported
separately. Missing cross-domain reconciliation or upload CPU remains unknown,
so global admission stays false even if association or the workload succeeds.

The artifact contains only bounded synthetic metadata, original verdict/state,
private-build provenance, build-info, symbols, counters and decisions. Runtime
configuration, tokens, private stdout and payload are not uploaded. Regression
fixtures are explicitly synthetic; only a successful actual consumer result
could establish live association. Compilation does not certify memory. No
result here certifies AWG resource admission, solves the old master timeout,
or authorizes a release. Keep 32 streams, 320 MiB Go, 384 MiB RSS, file/volume
caps, timeouts, the full 5% criterion and every original failure unchanged.

## Saved overflow correction

The current workflow replaces the diagnostic invocation with saved-input tests
only. It has no build, daemon, socket, stress or Release entry point. It obtains
the original artifact through read-only Actions API, verifies its repository,
run/attempt/head, byte size, SHA256 and every member's CRC/size before replay.
The original ZIP bytes are retained unchanged. The frozen prior consumer and
the corrected consumer process the same input.

Only the exact producer control `{kind: overflow, seq: positive integer}` in
its original first-overflow position gets a fatal overflow classification.
Ordinary rows still require the common run identity, including rows after the
control. Extra/missing control fields, bool/float/negative sequence values,
duplicates and prefix loss cannot turn an incomplete journal into a positive.
No missing identity is filled and no control is removed for full validation.

Derived-copy regressions cover these failures. The complete native positive
control is explicitly synthetic 32-stream contract data; the original native
tails do not exist and are never reconstructed. The complete original Go
snapshot files and fixture identity journal provide separate real positive
controls. Neither a partial connection association nor a corrected error name
admits the original full operation history, resource budget or release.

For a later producer change, charge the exact compact encoded bytes once and
reserve bounded completion/control space before accepting more records. Keep
an independent compact all-operation ledger and a separately bounded snapshot
prehistory, freezing the latter on a real error. A ring must not silently stand
in for full operation evidence: eviction or capacity loss of any required proof
still rejects full coverage. Existing retained bytes can test encoding and
capacity decisions; they cannot prove the missing tail fits or establish new
CPU savings. No limit, sampling rate or acceptance threshold is raised here.

## Reserved completion and a separate frozen interval (version 2)

Native role output now partitions its existing 16 MiB budget: 15 MiB for the
full stream and 1 MiB for history. Each partition prepays 64 KiB for its encoded
metadata and completion. The exact compact ASCII JSON bytes and newline are
charged before writing. One of the existing 300,000 record slots is reserved for the terminal.
The first lost full-stream record latches loss; shorter
later records cannot reenter that stream. The reserved footer preserves the
run identity, independent terminal and bounded connection summaries, counts,
first loss boundary and accepted-body digest. Missing completion still rejects.

History contains original TCP observations with an independent contiguous
sample index, a bounded five-second ring, explicit eviction counts and bounded
identity metadata. The first actual I/O exception (excluding transient
`BlockingIOError` and `InterruptedError`) freezes the ring and its actual intent,
outcome, original call times and completed-byte frontier. That capture is
flushed before returning from the diagnostic callback; completion is appended
separately, and a missing final footer still refuses admission. Later events cannot
replace that operation. Capture, I/O and publication times remain distinct.
A long call, missing intent, metadata overflow or insufficient interval does
not acquire whole-call coverage. `consume.saved_interval` checks this receipt
separately; it never supplies full association or CPU admission. Both files
must survive the existing gather path. Original version-1 sources stay intact
and retain all their previous rejection decisions.

The Go writer similarly prepays a 4 KiB completion inside its unchanged 16 MiB
file cap, charges actual Encoder output and emits a single identity-bearing
failure receipt. It stops after loss. Endpoint, frame and byte overflows remain
fatal. Ordinary process termination can still preclude a Go completion; this
change does not manufacture a final sampler receipt or close a CPU boundary.
Negative raw `SendUsed` remains an explicit state-validation refusal.

This successor job authenticates the original ZIP, replays its unchanged
prefixes without inventing missing terminals, exercises the actual writers
and readers, and compiles both overlaid components. The isolated Go writer
unit package uses the exact verbatim writer from the overlay. It creates only
temporary files. No component, socket scenario or stress entry is executed.
Its external wait4 covers verification/build work, not the earlier workload.
Added history, serialization, stopping and gather costs require measurement on
the real path before any conclusion about the unchanged 5% CPU criterion.
