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
