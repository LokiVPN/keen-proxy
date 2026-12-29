# Documentation development

## Build locally

Use Python 3.12+:

```sh
make docs-preview
```

This creates `.venv-docs`, builds the documentation in strict mode in `site/`, and serves it on port 8097. Set `DOCS_PORT` to use another port. `make docs` builds without serving. The equivalent manual steps are:

```sh
python3 -m venv .venv-docs
.venv-docs/bin/pip install -r requirements-docs.txt
DOCS_SITE_URL=http://localhost:8097/ .venv-docs/bin/mkdocs build --strict
python3 -m http.server 8097 --directory site
```

Open `http://localhost:8097/` for English and `/ru/` for Russian. The server serves static files only.

## Embedded engine modules

Run `go mod download` after cloning; no Git submodules are required. Root `go.mod` keeps upstream import paths and pins sing-box-lx `v1.14.4-lx.37` plus the corresponding WireGuard/AWG, sing-tun, gVisor and uTLS forks through five versioned `replace` directives. Go does not inherit replacement directives from dependencies; keep all five pins in the root module and review them together when updating the engine.

The WireGuard/AWG replacement pins the exact [Leadaxe fork](https://github.com/Leadaxe/wireguard-go-awg2-lx) revision used by the sing-box-lx release. The receive queue uses packet-sized buffers.

KeenProxy limits WireGuard/AWG socket reads on Linux to 32 datagrams per batch instead of 128. Each receive loop reserves 2 MiB instead of 8 MiB for those slots; a tunnel has separate IPv4 and IPv6 loops, and every WireGuard/AWG endpoint, including subscription nodes, has its own. The smaller batch disables receive GRO but keeps batched reads and transmit GSO; kernels older than 5.12 have no UDP receive GRO anyway.

Makefile and CI select Go **1.27.5** from the root `go.mod` `go` directive, preserving main's language floor. For direct commands, use `GOTOOLCHAIN=go1.27.5 go …` when your PATH selects a different compiler. Do not copy the entire upstream `LX_TAGS`: KeenProxy owns a smaller full/lite feature set and does not enable the tags requiring `-checklinkname=0`.

Release source archives contain the module manifests and build scripts. Rebuilding fetches the exact versions verified by `go.sum`; it does not require Git submodule initialization. Do not replace pins with `@latest`.

## Memory regression gate

The public local targets `make build`, `make build-router`, and `make build-router-lite` require both the comparison gate and the continuous AWG stress gate before producing application binaries, including under parallel make. A public local entry point does not bypass either gate. The CI-only targets `make build-router-ci` and `make build-router-lite-ci` compile the same full and lite router artifacts and do not run or certify either memory gate. Docker (including permission to run privileged containers), Python 3, Git history, and the Go toolchain from `go.mod` are required to run the gates. The comparison gate needs the fixed baseline commit. Run the gates independently with:

```sh
make memory-regression-unit
make memory-regression
make memory-stress
```

CI compiles the router artifacts without either gate:

```sh
make build-router-ci
make build-router-lite-ci
```

Those targets do not certify memory. Do not use them instead of the public local targets when a binary must have passed both gates.

The gate builds the current source and the fixed accepted main checkpoint `e6a1a1df2730418cf9edc2a71df4cec3e99be255`, using the compiler selected by the current Makefile. The reference retains that checkpoint's full-build tags, including AWG, XHTTP and native TrustTunnel; the candidate takes its current full-build tags from `make memory-build-settings`. Both daemons run the same synthetic two-WireGuard configuration and TCP/UDP workload, without a router, production credentials, or external test destinations. Namespace and firewall changes stay inside uniquely owned disposable Linux containers.

This reference explicitly accepts the current build's memory footprint as the starting point for future regressions. It is a baseline-policy reset, not a memory fix or a cancellation of the retained failures against the parent of PR #25. That reset left thresholds, sample counts and the separate 320 MiB AWG stress contract unchanged; the later absolute-allowance adjustment is documented below. The historical release-recovery boundary remains the independent pre-AWG commit documented below.

This main-branch ancestor has the same application sources and full-feature build inputs as the accepted `37d196c` build; byte-for-byte ARM64 binary equivalence was verified with the gate compiler and flags. Keeping the immutable reference in main history preserves it after squash-merging and deleting the PR branch, without an extra tag or network fetch. Full repository history remains required.

Paired runs measure idle, loaded, TCP-drained, and repeated-Apply phases: seven pairs, and fourteen when the first seven are inconclusive. The loaded phase carries concurrent TCP streams and verified UDP exchanges on both tunnels. After TCP closes, the same two UDP sockets keep exchanging payloads during the drained measurements. Zero client/server TCP streams, fresh UDP echoes, and exactly one daemon session per tunnel prove the drain; arbitrary residual tracker entries are not classified as UDP. Samples taken during the Apply cycles count toward the repeated-Apply peak; that phase's RSS and anonymous RSS medians use only the settled samples after the last Apply, so a slower host that takes more samples during Apply cannot shift the median. Each phase compares RSS, anonymous RSS, and the sampled RSS peak. The increase is the Hodges–Lehmann shift: the median of every candidate-minus-baseline difference across runs. A shift greater than `max(10% of the baseline median, 12 MiB)` fails the gate; equality passes. With an even number of runs, the baseline median is the lower middle value, so the relative allowance errs toward failing. Missing samples, failed transfers, incomplete TCP drain, and failed Apply operations are errors, not skipped checks. No forced GC or scavenging changes the measured process.

The absolute allowance was explicitly raised from 8 to 12 MiB after identical-binary A/A evidence: two of ten native ARM64 comparisons falsely failed on reapplied anonymous RSS, with a maximum positive delta of 9.62 MiB; a separate GitHub AMD64 comparison failed in the same phase/metric at 9.42 MiB. Original reports remain retained. Twelve MiB provides policy headroom above those observations, not a statistically established noise bound. This reduces growth-detection sensitivity by up to 4 MiB; it is not a memory fix or a guarantee against false alarms. Rescoring those same inputs is post-hoc evaluation, not an independent calibration. The 10% relative allowance, three-run medians, reference, workload and separate AWG 320/384 MiB limits remain unchanged.

The comparison later moved from three to seven paired runs because the repeated-Apply level is noisy within one process. sing-box calls `runtime.GC()` right after each new core starts, while the replaced core is still partly reachable. The heap goal then rises to about twice that combined live heap, so the heap grows freely through the next Apply cycles and RSS keeps that high-water mark: in a local trace, the runtime's two-minute periodic GC lowered RSS by only about 3 MiB. The settled level therefore depends on GC timing rather than on retained objects. Across 60 runs of the unchanged reference binary in 20 GitHub AMD64 jobs, repeated-Apply RSS had a standard deviation of 5.7 MiB (82.8 to 113.1 MiB), against 0.4 to 0.5 MiB in the idle, loaded and drained phases. Resampling those runs, a seven-run median instead of a three-run median lowers the identical-binary delta deviation from 4.7 to 2.7 MiB and the false-failure rate for a real +5 MiB shift from 7.1% to 1.3%, while detection of a +15 MiB regression rises from 78% to 89%. The thresholds, reference and workload are unchanged. Forced GC stays excluded because it would measure a state that the daemon does not reach by itself.

The gate later gained a fixed second stage and the Hodges–Lehmann shift, because seven pairs still failed falsely after PR #28 added a steady 1 MiB. The v0.15.2 release run failed at +14.4 MiB, while the same commit measured +2.4 MiB in its CI run. Across 124 GitHub AMD64 jobs, 658 runs of the unchanged reference binary gave repeated-Apply RSS with a standard deviation of 5.4 MiB and a right tail up to 117 MiB. Within one job, baseline and candidate residuals of the same pair had a correlation of 0.02, so each process varies independently. Pairing therefore cannot cancel this noise, and a median of per-pair differences is no better than a difference of medians. More runs and a more efficient shift estimate do help. With seven pairs, the gate passes only when every shift is at most the allowance minus 4 MiB. Any other result never fails on its own: the runner adds pairs 8 to 14 once and decides on all fourteen. The first seven pairs stay in the decision. The first-stage `report-first-stage.json` is kept next to the final `report.json`. Nothing is rerun until it passes, and the thresholds, reference and workload are unchanged.

Resampling those runs with 100,000 draws of all three repeated-Apply metrics together gives these failure rates:

| Candidate | Seven pairs, difference of medians | New gate | Second stage runs |
|---|---|---|---|
| Code before PR #28 | 1.27% | 0.01% | 9.3% |
| Code after PR #28 | 2.08% | 0.05% | 14.3% |
| That code +5 MiB (about +10.6 MiB, within the allowance) | 23.2% | 16.7% | 82.4% |
| That code +10 MiB (about +15.6 MiB) | 89.4% | 96.1% | 99.1% |
| Reference +8 MiB | 9.4% | 2.1% | 53.2% |
| Reference +12 MiB (at the allowance) | 54.4% | 53.6% | 93.9% |
| Reference +14 MiB | 79.8% | 88.1% | 98.4% |
| Reference +16 MiB | 93.0% | 98.4% | 99.7% |

False failures drop and growth above the allowance is caught more often. Growth below the allowance fails less often, which is the gate's contract. The gate targets a stable shift. Growth that appears in only some processes, such as an intermittent spike in 30% of runs, moves the median pairwise difference less than the spike itself and is caught less often than before. The old gate caught such cases mostly through noise, so neither gate is a reliable detector of them. The bootstrap treats runs as independent. It ignores a small job-level component of about 1.3 MiB standard deviation, which cancels when it moves both binaries alike. Of 70 real seven-pair jobs, 5 (7.1%) would have needed the second stage, including the v0.15.2 failure. A second stage adds 14 scenarios, about 10 minutes on GitHub runners, so the average **Memory regression** job grows by about 1 to 1.5 minutes from about 12 minutes.

A separate candidate-only AWG run proves traffic and records its memory. It stays outside the common WireGuard medians even though the accepted reference also supports AWG. This keeps the shared WireGuard workload and AWG smoke scenario separate; it is not the continuous stress gate below.

Reports, raw samples, transfer evidence, logs, and build identities are retained under `.agents-work/memory-regression/`. **Memory regression** uploads that comparison evidence even when the job fails. Each AWG stress job uploads its own `awg-stress-<run>-<attempt>-<arch>` artifact with the same evidence coverage, including failures. **Router builds** uploads no memory evidence. Review the report before changing a threshold or baseline; do not raise a budget merely to make a regression green. A threshold or baseline change requires a separate rationale and before/after measurements.

The fixture runs at the Docker server's native Linux architecture. Results are not an ARM64/MIPS hardware certification, a long-duration leak audit, or a DNS-leak/security guarantee. The gates measure the full daemon with production protocol features but without embedded UI assets; router cross-builds still compile the normal UI-enabled binaries. Public local build entry points do not bypass either gate when Docker is unavailable. The CI-only router targets compile without those gates and are not a local substitute for them.

### Runtime and conflicting host measurements

Local build gating is deliberate: the public targets `make build`, `make build-router`, and `make build-router-lite` stay fail-closed, including under parallel make. CI no longer couples those gates to router compilation; the independent jobs are described below, next to the stress gate. Tagged release assets still run both gates before the public router targets. A successful serial run schedules at least 10 minutes 25 seconds of measurements and Apply pauses: fifteen comparison scenarios at 38 seconds each, plus 55 seconds of stress phases. When the comparison needs its second stage, twenty-nine scenarios raise that to 19 minutes 17 seconds. Baseline/candidate/server compilation, downloads, image builds, startup, drain waits, evidence handoff, frontend compilation, and router cross-builds add time; cold runs take longer. This is a lower bound for serial execution, not a completion-time guarantee. Avoid parallel make and competing CPU/memory workloads when collecting comparable measurements; prefer a controlled Linux build host.

If a local comparison fails while the **Memory regression** job passes:

1. Stop the build and retain that run's `report.json`, any `report-first-stage.json`, raw phase samples, logs, and manifest. The CI pass does not erase or override the local failure.
2. Compare source/binary identities, Go toolchains, protocol tags, Docker architectures and resource limits. Record host CPU/memory pressure and other workloads; different architectures or environments are separate observations, not interchangeable repetitions.
3. Investigate the failed phase and distinguish a reproducible increase from an identified environmental cause. If such a cause is corrected, record a separate measurement and retain the original failure and explanation. Do not retry merely until a run passes, force GC, or change thresholds/baseline to hide the result.
4. If the discrepancy remains unexplained, keep the local build blocked and review the evidence. Do not bypass the local gate with `-o`, `build-router-ci`, `build-router-lite-ci`, direct build commands, or a previously successful CI result. A passing **Router builds** check does not certify memory.

### Provider rules memory

Run the candidate-only provider workload from the repository root with Docker available.

```sh
sh test/memory/run.sh --provider
```

Each size runs twice with a fresh candidate daemon, first with `provider_rules` on and then with `provider_rules.off: true`. Both use the same synthetic HTTPS subscription with a Happ routing header, two WireGuard tunnels, and fixture data. The realistic-size geosite and GeoIP files are 10,900,000 and 16,300,000 bytes respectively, with 20,000 referenced domains and 35,000 referenced prefixes. The limit files are exactly 16 MiB each, with 100,000 referenced domains and 200,000 referenced prefixes. The realistic wire sizes are rounded from published assets. [Geosite size](https://github.com/Loyalsoldier/v2ray-rules-dat/blob/release/geosite.dat) · [GeoIP size](https://github.com/Loyalsoldier/v2ray-rules-dat/blob/release/geoip.dat)

The workload checks the first Apply with both downloads, a successful refresh that reuses the files, and an Apply against a fresh source URL with one file temporarily missing. The scheduled geo retry must restore that file without refetching the subscription. The rules-off control waits for the same retry interval. The watchdog must acknowledge 20 changes to a synthetic ARP table. A LAN client verifies replies for 4,096 distinct provider names. It verifies the same TCP and UDP echoes on both tunnels after warmup and every batch of 64 queries in both runs. The two runs must report identical verified payload totals. After traffic stops, both runs measure a three-second publication window. With rules on, the DNS fallback file must contain all 4,096 answer addresses by the end of that window. With rules off, the file must be absent. A scheduled node failover must save the new selection while preserving the subscription payload and the saved configuration.

The isolated container uses 2 GiB with swap disabled, a 2 CPU quota, and CPU affinity `0-1`. The measurement verifies the daemon's soft Go limit of 320 MiB. RSS and lifetime `VmHWM` must each stay strictly below 384 MiB. Procfs samples capture RSS, high-water RSS, and process CPU ticks at operation boundaries. A test-only sampler reads current heap and cumulative allocations using Go runtime metrics on a 20 ms ticker and immediately after encoding a subscription snapshot. The heap peak uses samples within the operation window. Each phase that saves a snapshot requires an in-window checkpoint from that save. The report includes rules-on minus rules-off deltas for the paired phases. Heap and CPU deltas are diagnostic. Missing measurements, failed phase checks, process or container failure, and cleanup errors fail the run.

Find the report at `.agents-work/memory-regression/run.*/results/provider/provider.json`, alongside container state, logs, and per-case artifacts with raw heap samples. The WireGuard comparison and the continuous AWG stress gate have their own commands and results.

### AWG memory stress

`make memory-stress` (`sh test/memory/run.sh --stress`) is a separate gate. It builds only the current daemon and the test server, copies the fixture, and does not archive, build, or run the comparison reference. The result is not an input to the comparison report.

The container is uniquely owned, uses `--network none`, and is privileged so the fixture can create its own namespaces. Limits are 2 GiB of memory with swap disabled, a 2 CPU quota, and affinity `0-1`. The container parent gets `GOMAXPROCS=2`, `GOGC=100`, and `GOMEMLIMIT=off`. The 320 MiB Go limit applies only to the measured daemon inside the fixture; it is a soft budget, not a production default or an RSS cap. Container memory also includes the synthetic remote peer. If the Docker engine reports fewer than 2 CPUs, the run fails instead of dropping affinity or quota. The runner checks the applied memory, swap, CPU, affinity, network, and parent environment before starting; a mismatch is a failure.

The fixture drives 32 continuously progressing TCP streams through the first AWG tunnel with MTU 1280 and `S4=12`; a second ordinary WG tunnel stays idle. It measures 5 seconds idle, 30 seconds under load, and 20 seconds after both the daemon and server report zero sessions. Verified payload echo must reach at least 50 Mbps over the actual load window, and RSS and lifetime `VmHWM` must stay below 384 MiB. Stalls, low load, threshold breaches, and cleanup errors fail the gate. There is no retry and no forced GC. Evidence stays under `.agents-work/memory-regression/` even when the run fails. Owned containers and images are removed on every exit; if copying in-container temporary files fails, that limit is reported and the container is still removed.

Throughput uses the publication timestamps of the same two counter snapshots; memory and CPU phases retain their own wall-clock duration. Exported evidence keeps private file modes and is handed to the invoking host UID/GID only after the workload is confirmed stopped. A constrained, separately tracked helper mounts only this run's evidence trees; ownership handoff failures fail the gate without preventing cleanup.

If AWG stress fails on an individual stream's progress deadline under load, look for `results/stress/stress.artifacts/live-stall.json` in that attempt's artifact. It contains the rejected traffic publication, stream index, and client port mapping. When the RSS sample is available and below the ceiling, it also includes bounded TCP socket snapshots taken before the test stops the client. The snapshots are sequential and do not by themselves identify the cause of the stall. After the first snapshots, the still-failing run follows the stalled stream for up to 10 seconds and records in `recovery` whether it resumed and how much the other streams moved. If the client publication stops advancing, `recovery.error` says so instead of reporting a stream that stayed flat. It then takes a second set of socket snapshots (`tcp_after_watch`), queries the daemon statistics directly (even if the client has exited), saves the router and WAN `/proc/net/udp` and `/proc/net/udp6` tables with their drop counters (`udp`) and the router and WAN `ip -s link` interface counters (`links`), `ip -details address show` output (`addresses`) and `ip route show table all` output (`routes`), including the `memwg1`/`memwg2` TUN interfaces and their device routes that disappear when `sbserver` exits (the later `failure-topology.json` no longer shows them), records the client state (`client_before_signal`) and the start of intentional shutdown (`diagnostic_shutdown_at`), and only then sends `SIGQUIT` to the measured daemon and the test server so that every goroutine stack is written to `keenproxy.log` and `sbserver.log`. `recovery.ended_by` says why the watch ended: `recovered`, `client_error`, `client_stopped`, `deadline` or `observation_error`. The echo server closes a connection after 5 seconds of blocked I/O and logs each closure. `echo.timeouts` and `recovery.echo_timeouts_observed` share one cutoff, `echo.until`, the end of the watch; `echo.timeout_count` is the server's total. The echo server sees `sbserver`'s outbound connections, so a closure cannot be matched to a client stream: compare its time with `recovery.errors_published_at`, the time the client published its first error. The artifact does not claim that a closure caused the failure. A goroutine dump counts only when a new `SIGQUIT: quit` header appears in that process's log after the signal; otherwise the process is reported as `exited without a SIGQUIT dump` with its status, because a Go panic also exits with status 2. `diagnostic_signal_at` records the first confirmed dump. When the client then fails to stop cleanly, the result records `diagnostic_signal_at` and `client_last_publication` (`published_at` and `live`, or `error` when unreadable) next to `stop_error`. `live: 0` marks the terminal publication; a positive `live` is a heartbeat left by a killed client or a failed final write. The client stamps its terminal publication after closing its sockets, so neither time shows whether the error came before or after the dump, and the result does not attribute the error to either. This evidence does not change the verdict: the run has already failed. Successful runs record each stream's longest pause between verified echoes in `traffic.per_stream_max_gap_seconds`. A client socket error names its stream and local port, and a client exit is reported as `stress client exited`, not as a daemon exit.

`socket_owners` contains the router and WAN `ss -tunap` snapshots from before `SIGQUIT`. It preserves the processes owning UDP sockets and TCP listeners, which may no longer be present in `failure-topology.json`.

AWG stress records up to 2,048 SYN, FIN or RST headers per namespace for the loaded tunnel's synthetic echo destination, starting before load. `tcp-control-router.log` sees the LAN leg; `tcp-control-wan.log` sees the kernel-side connection to the echo server. The userspace tunnel leg may not appear in either. Compare the interface, direction, TCP tuple, and Unix timestamp. Use `failure_observed_unix_seconds` in `stress.json` to locate the failure. Ignore packets at or after the earliest available cutoff: `client_close_unix_seconds` (the traffic helper is about to close its sockets), `client_stop_unix_seconds` (the runner's first stop attempt), or `diagnostic_shutdown_unix_seconds` in `live-stall.json` (before `SIGQUIT`). Nearby times do not identify the same stream across separate TCP connections. The text logs contain no payload; check their summaries for drops or a full packet budget. Startup failures appear in `tcp_trace_errors` without changing the workload verdict.

Local `make build`, `make build-router`, and `make build-router-lite` run this gate and `make memory-regression`. CI does not repeat that coupling and does not use `make -o`. Independent jobs run on separate runners. A failure in one does not cancel or skip the others.

- **Memory regression** runs `make memory-regression` with full Git history and uploads comparison evidence even when the job fails.
- **AWG stress (320 MiB)** and **AWG stress ARM64 (320 MiB)** run `make memory-stress` on native AMD64 and ARM64 GitHub runners. Each job preserves its own evidence and must pass before release packaging.
- **Router builds** runs `make build-router-ci build-router-lite-ci` with Go and Node. It does not run either memory workload, does not upload memory evidence, and does not certify memory.

**Tests and builds** and **Network integration** are unchanged. A green **Router builds** result is not a memory result.

**OpenWrt TPROXY integration** (`make integration-openwrt`) runs the ARM64 daemon in Docker with pinned OpenWrt 24.10.5 userspace and real `iptables-nft`. It checks saved TPROXY startup and switching to REDIRECT and back, including the kernel's entry jump and TPROXY rule. Use an ARM64 Docker engine with `NET_ADMIN` and nftables/TPROXY support. The test uses Docker's Linux kernel, not the OpenWrt firmware kernel, and does not exercise UDP forwarding.

**OpenWrt QEMU** boots the stock OpenWrt 24.10.5 and 25.12.6 images (x86-64 and armsr/armv8) with their own kernel, procd and firewall4 in 256 MiB of RAM. It installs the lite ipk or apk with its dependencies from the official feed, then checks from a LAN client in a network namespace: IPv4 and IPv6 DNS interception, LAN names, TCP interception, the IPv6 TPROXY rule, `fw4 reload`, reboot (with KVM or HVF only: an emulated reboot can stall) and package removal. Run it locally after `make openwrt-packages` or `tools/openwrt/package.sh vX.Y.Z --arch arm64`: `python3 test/openwrt/qemu.py --release 25.12.6 --target aarch64 --packages DIR`, where `DIR` holds the lite package (and optionally `luci-app-keenproxy`). It needs `qemu-system-*`, internet access for the feed and, for aarch64, UEFI firmware. KVM or HVF makes it faster; QEMU emulation also works.

**Entware update integration** (`make integration-entware`) installs official ARM64 Entware packages in a disposable Debian container and runs the protected bootstrap with the released 0.9.2 baseline and a local candidate. Actual IPv4 and IPv6 probes check that forwarding is blocked before service startup and restored after a successful update or automatic rollback. LAN access to the router stays available. The test uses the stock `S99keenproxy` controller and requires a privileged ARM64 Docker engine with legacy IPv4 and IPv6 Netfilter support. It exercises Docker's Linux kernel rather than Keenetic firmware.

For tagged source outside historical recovery, the release asset job runs `make memory-stress` and `make memory-regression` as separate steps, then `make -o memory-stress -o memory-regression build-router build-router-lite` with the existing release identity arguments. Both `-o` flags are permitted only after the corresponding step has succeeded in that same job. GNU make `-o` marks those phony targets already satisfied so the public targets do not repeat the gates. Public targets are required because older AWG tags do not define the CI-only names. A missing gate target fails and never selects historical recovery. `-o` is not an environment bypass, a cache, or a local shortcut. Do not use it unless both separate steps have just succeeded in the same job.

The Release workflow in this repository checks the exact version tag. The independent CI jobs run before the asset job, which also runs both memory gates before building binaries. Repository protection rules are configured separately. [Release procedure](https://github.com/LokiVPN/keen-proxy/blob/master/RELEASING.md#build-a-lokivpn-release)

Historical release-asset recovery from `main` is explicitly limited by Git ancestry to commits at or before the fixed pre-AWG boundary `9d398fb3754036cbe35df1cf07098164ff62a9d5`, including `v0.8.0`. Current workflow CI is still required, and the tagged version is checked before expensive work. Recovery leaves tagged source unchanged and runs its original Makefile/protocol flags for Go tests, vet, network integration, frontend tests, and full/lite router builds with the requested release identity. A visible notice and uploaded `.agents-work/release-legacy/<run>-<attempt>/` manifest, command log, and exit code record this separate verification contract, including failures; they are not memory measurements or AWG certification, because that source does not support AWG. Commits outside this ancestry must pass both memory gates; missing targets fail rather than selecting recovery. Existing assets must remain byte-identical before missing assets are published. See [RELEASING](https://github.com/ordo-systems/keen-proxy/blob/main/RELEASING.md#github-setup-and-recovery).

## Security scanning { #security-scanning }

`make vulncheck` runs `tools/vulncheck.sh`. It builds a pinned govulncheck and scans `./cmd/keenproxy` for linux/amd64 with cgo disabled, the `go.mod` toolchain, and both the full and lite Makefile tags, so standard-library advisories match the compiler and build configuration of the router binaries. Other architectures share the module set, but architecture-specific code is analyzed only for amd64; test tooling is outside the scan. Govulncheck fails only on vulnerabilities reachable from KeenProxy code; module-only findings are informational. The scan needs network access to the Go vulnerability database.

The **Security scans** workflow runs the same check on pull requests, on `master`, and daily. Scheduled and manual runs also rescan the source of the latest published release with that release's toolchain and tags. A new advisory can fail an unrelated pull request: update the dependency or the `go` directive instead of skipping the scan. A failed release rescan calls for a patch release.

The **CodeQL** workflow analyzes Go (compiled with the full protocol tags) and the workflow files on pull requests, on `master`, and weekly. Findings appear in the repository's code scanning alerts.

`make test-race` repeats the full-build and lite Go tests of `make test` with `-race`. The race detector requires cgo, so the target sets `CGO_ENABLED=1` and needs a C compiler on Linux; the tests run several times slower. The **Race detector** workflow runs it on pull requests and `master`. It is a separate workflow, so Release, which calls CI, does not depend on it. It finds only races that the tests execute and does not cover router builds, which use `CGO_ENABLED=0`.

These checks are advisory until repository rules make them required. They find known issues; they do not prove the absence of vulnerabilities.

### Software bill of materials

New releases publish `keenproxy.spdx.json`, an SPDX 2.3 JSON SBOM listed in `SHA256SUMS` and covered by the [release provenance](getting-started.md#verify-release-provenance) attestation like every other listed file. `tools/generate-sbom.sh` runs a pinned Syft over every router binary. Go modules, replacements, and the standard library version come from each binary's embedded build information, so the SBOM reflects the actual build tags and toolchain.

The document uses the commit time as its creation time and a namespace derived from the version, the commit, and a digest of the normalized document. Rebuilding the same payload yields identical bytes, so a release repair can verify an already published SBOM. Tags without the generator publish no SBOM, and their repairs keep the original layout. To produce one locally after `make build-router build-router-lite`, run `make sbom`; it writes `dist/keenproxy.spdx.json` and uses `RELEASE_VERSION` when set.

## Edit and translate

Maintain matching Markdown filenames under `docs/en/` and `docs/ru/`. Navigation is configured in `mkdocs.yml`; the i18n plugin creates language switching and localized search/navigation. Add screenshots under `docs/assets/screenshots/` in both UI languages. Capture only synthetic sessions and update related captions when screens change.

Run `make check-language` to check localization boundaries and provider-neutral wording.

## KeeneticOS WebUI prototype

The loopback fixtures in `test/keenetic-webui/` add a native KeenProxy route to
a verified KN-3812 Angular bundle in memory. They exercise the stock sidebar,
sign-in flow, role checks, and unsaved-draft dialog with synthetic HTTP and RCI
responses. Serving a production page through the router's management address
requires a separate ingress and API authorization design.

Use Python 3.10 or later and a Chromium headless shell for the behavioral suite.
Supply your own supported WebUI bundle and the pinned
[Zone.js 0.15.1 browser file](https://cdn.jsdelivr.net/npm/zone.js@0.15.1/bundles/zone.umd.min.js).
The runner checks both file hashes. Add `--baseline` for the unmodified menu
control.

```sh
python3 -B test/keenetic-webui/full_bootstrap.py \
  --bundle /path/to/main.js \
  --zone-js /path/to/zone.umd.min.js \
  --browser /path/to/chrome-headless-shell
```

For Orca screenshots, install `PySquashfsImage==0.9.0` in an isolated Python
environment and use the KN-3812 stable 5.1.10 image from the
[official firmware archive](https://osvault.keenetic.net/KN-3812/5.01/).
The fixture checks the firmware and WebUI hashes and prints stock, administrator,
and read-only URLs. Open the stock and administrator URLs at the same viewport
and theme before comparing the OPKG menu. The archive supplies the matching
styles, icons, and fonts.

```sh
python3 -B test/keenetic-webui/orca_fixture.py \
  --firmware /path/to/KN-3812_stable_5.1.10_5.01.C.10.0-0.bin
```

### KeenProxy shortcut in Applications

The Applications preview loads a script and a stylesheet from
`tools/keenetic-webui/` alongside the stock 5.1.10 assets. The card occupies
the first column of the Applications grid on `/apps` and opens the current
KeenProxy panel. It follows the stock column layout and stays visible when
the built-in application list is empty. The default destination is HTTP
port 8086 on the current host, whether the router's LAN IPv4 address or
`my.keenetic.net`. A different deployment can set
`data-keenproxy-panel-url` on the script element to an absolute HTTP or HTTPS
panel URL.

Run the firmware fixture with `--applications-card` to compare the stock
and extended Applications pages. Add `--panel-url` to override the link in
the preview.

```sh
python3 -B test/keenetic-webui/orca_fixture.py \
  --firmware /path/to/KN-3812_stable_5.1.10_5.01.C.10.0-0.bin \
  --applications-card --panel-url http://127.0.0.1:8086/
```

The browser regression fixture clicks the shipped card from both hosts and
checks that the KeeneticOS session opens the server-rendered setup page. It
uses a synthetic router and needs Chromium but no firmware archive.

```sh
KEENPROXY_TEST_CHROMIUM=/path/to/chromium \
  go test -count=1 -tags with_quic,with_utls,with_wireguard,with_awg,with_gvisor,with_xhttp,with_trusttunnel \
  ./internal/api -run '^TestApplicationsCardOpensAuthorizedPages$'
```

### Entware package for KN-3812

Build the optional card package with Python 3.

```sh
python3 tools/keenetic-webui/build-ipk.py .agents-work/keenetic-app-card
```

Copy the resulting `keenproxy-app-card_0.1.0-1_all.ipk` to the router.
Run the following command in the Entware shell, using the path to the copy.

```sh
opkg install /path/to/keenproxy-app-card_0.1.0-1_all.ipk
```

Open **Applications** at the usual KeeneticOS address and select
**Open panel** on the KeenProxy card. The link points to the running panel
on port 8086. The WebUI loads its Angular bundles from the firmware.
At install and Entware startup the package verifies the KN-3812 stable 5.1.10
(`5.01.C.10.0-0`) HTML, JavaScript and stylesheet fingerprints, then
bind-mounts the HTML with the two card assets embedded. When the fingerprints
change, the router serves its stock page.

Remove the card and restore the stock page with `opkg remove keenproxy-app-card`.

### KeeneticOS sign-in { #keenetic-auth }

On KeeneticOS sign-in is on by default. KeenProxy derives the origin from the
first private IPv4 address of the LAN interface (`lan.interface`, `br0` by
default) and expects the router's web interface on port 80 there; if it uses
another port, set the origin explicitly (`http://ROUTER_LAN_IP:PORT`). Browsers may use the router's LAN IPv4 address or `my.keenetic.net`,
each with the panel port (the port is omitted when it is 80); any other `Host`
is refused. To override the origin pass
`-keenetic-auth-origin http://ROUTER_LAN_IP` or set
`KEENPROXY_KEENETIC_AUTH_ORIGIN`; `-keenetic-auth-origin=off` disables
sign-in. On Entware, to keep such a setting across restarts and updates, put
it in the optional `/opt/etc/keenproxy/keenproxy.env`, for example
`KEENPROXY_KEENETIC_AUTH_ORIGIN=off`; `/opt/etc/init.d/S99keenproxy` reads
that file at every start, and updates and uninstall keep it. Only `KEENPROXY_NAME=value` lines are read (one pair of surrounding quotes is removed, and Windows line endings are accepted); nothing is executed, and other lines are ignored with a warning. If the
LAN interface has no IPv4 address at startup, the daemon and
routing still start, a single error is logged, and non-loopback requests get
`503` until restart. Sign-in needs `api.listen` to be empty-host, `0.0.0.0`,
`::` or the LAN IPv4 address. An origin that cannot be used, derived or set
explicitly (for example with `api.listen` `127.0.0.1:8086`), falls back to the
503 mode above with an error in the system journal; loopback keeps working.
The mode targets the LAN HTTP session protocol in KeeneticOS 5.1.10.

KeenProxy verifies the current session and the account's permissions for
each page request. An administrator (Web interface and command-line
permissions) can view and change settings. Read-only and manager accounts can
only view: writes get `403 KeeneticOS management access denied`. Other
accounts and demo mode are denied.
Signing out of either panel ends the router session.

A KeeneticOS session opens server-rendered pages. The browser-facing routes
under `/api` are `GET /api/session` and `POST /api/logout`. Access to the
[control API](#control-api) requires loopback. With KeeneticOS sign-in off,
non-loopback clients receive `403 local access only` for protected routes.

Recovery and non-Keenetic systems: forward the panel through SSH and open it
on loopback, which is always trusted. On Keenetic, use the Entware SSH server
on port 222; port 22 is the KeeneticOS command line. On OpenWrt, omit `-p 222`:

```sh
ssh -p 222 -L 8086:127.0.0.1:8086 root@ROUTER
# then open http://127.0.0.1:8086
```

On OpenWrt and other non-Keenetic systems KeeneticOS sign-in is off. Without
LuCI the panel is reachable only through such a tunnel. See
[recovering panel access](troubleshooting.md#recover-access).

### LuCI relay { #luci-relay }

`tools/luci-app-keenproxy/` holds the LuCI files. `root/` installs as is:
the menu (`/usr/share/luci/menu.d/luci-app-keenproxy.json`, node
`admin/services/keenproxy`) and the ACL group `luci-app-keenproxy`
(`/usr/share/rpcd/acl.d/`). `ucode/controller/keenproxy.uc` installs as
`/usr/share/ucode/luci/controller/keenproxy.uc` and
`ucode/template/keenproxy.ut` as `/usr/share/ucode/luci/template/keenproxy.ut`.
The package depends on `luci-base`, `ucode-mod-socket` and `keenproxy`.

The OpenWrt service sets `KEENPROXY_LUCI_SOCKET=/var/run/keenproxy/luci/relay.sock`.
The daemon serves LuCI pages only on that Unix socket. It creates the
`luci` directory with mode `0700` and refuses to listen if the directory or
its parent belongs to another user, is a symbolic link, or lets group or
others in (the parent must not be group- or other-writable). For its whole
life the listener holds an exclusive lock on `relay.lock` beside the socket:
a second daemon is refused instead of taking the path over, a socket left by
a crashed owner is replaced, and on exit the daemon removes the socket only
while the path still names the one it created. After a stop or a failed
start the service removes a leftover socket only while nobody holds the
lock. The socket starts before, and does not depend on, the TCP listener
from `api.listen`. Before connecting, the controller checks that the
directory and socket belong to root and the directory is `0700`; after
connecting, it requires the peer's credentials to be root's. Only root can
reach the socket, so its listener is the daemon and its client is LuCI. No
secret is needed.

LuCI authenticates the browser and resolves the ACL before it calls the
controller. The controller then:

- accepts only `GET`, `HEAD` and `POST`, a request target of printable ASCII
  under `admin/services/keenproxy` whose first segment is a daemon section
  (`overview` maps to `/`), with no dot segments or empty segments. `/api`
  is never forwarded;
- refuses a `POST` from a read-only session before reading its body, and a
  `POST` whose `Origin` is not exactly this LuCI origin (scheme, host and
  port). LuCI's `SameSite=strict` session cookie applies as well. Behind a
  reverse proxy that terminates TLS and forwards plain HTTP to uhttpd, the
  browser's `https` origin does not match, so such a setup is not supported;
- accepts header values of printable ASCII only. A control byte, such as a
  bare LF that uhttpd 24.10 passes to CGI, gets `400`;
- forwards `Accept`, `Content-Type`, the LuCI language as
  `Accept-Language`, only `keenproxy_*` cookies, and the relay headers below;
- limits request bodies to 8 MiB (`413` beyond, after reading and dropping
  up to 64 MiB so the browser gets the answer), response headers to 64 KiB,
  wrapped pages to 4 MiB (a larger page gets its own error message) and
  downloads without a declared length to 32 MiB. uhttpd stops a LuCI request
  60 s after it starts, whatever it has sent, so the controller keeps one
  monotonic 50 s budget for the daemon: connecting, sending and receiving
  get only what is left, and nothing starts once it is spent. A support
  archive requested through LuCI must be ready within 40 s. The browser side
  is checked between chunks only: LuCI reads the request body and writes to
  uhttpd with blocking calls and offers no poll, so a client that sends or
  reads slowly is bounded by uhttpd's network timeout and 60 s request
  limit. The browser gets `413` cleanly when the whole oversized body (up to
  64 MiB) arrives in time; a larger or slower body gets the `413` early, or
  uhttpd ends the request, and the browser may see a reset connection.

| Header | Value |
| --- | --- |
| `X-KeenProxy-LuCI-Role` | `write`, or `read` when LuCI marks the node read-only for the session. |
| `X-KeenProxy-LuCI-User` | LuCI user name. |
| `X-KeenProxy-LuCI-Session` | LuCI's per-session CSRF token, which LuCI already shows to the page and which cannot sign in. The daemon keeps a hash of it to bind drafts to the session. |
| `X-KeenProxy-LuCI-Base` | Page prefix, for example `/cgi-bin/luci/admin/services/keenproxy`. |

The daemon requires exactly one value of each relay header, a role of `read`
or `write`, a user and token of plain characters and a plain absolute prefix;
otherwise it answers `403`. `read` cannot write, and `/api` stays closed on
the socket. On the TCP listener any relay header gets `403`, even from
[trusted loopback](#control-api), so the relay never changes TCP access.

The controller speaks HTTP/1.1 to the daemon and checks `Content-Length` or
chunked framing. A full page sets `X-KeenProxy-Frame: page`; the controller
reads it completely, wraps it in the LuCI header and footer, and sends it
with `Cache-Control: no-store`. LuCI buffers whatever a controller prints
until it returns, so other responses bypass it and go straight to uhttpd's
CGI output. A response with a declared length streams through with that
length, so a cut download stays incomplete in the browser. A chunked
response, such as the support archive, is spooled to an unlinked file in
`/tmp` and sent with its length only when its final chunk arrived and the
stored size matches every byte written. One spooled archive at a time may
exist (`503` while another is being prepared), so `/tmp` holds at most
32 MiB for it; a `/tmp` failure, including a lock file that cannot be
created, gets `507` and nothing is sent.
Otherwise the controller shows a LuCI error page with `502`. A `HEAD`
response carries no `Content-Length`.

**Diagnostics → Configuration** puts a checked file back into the form only
up to 256 KiB, since escaped text makes the page several times larger. A
larger valid file stays in daemon memory, bound to the session, until a
timer frees it after 15 minutes. **Apply** reserves it, so only one of
several concurrent Applies uses it; a successful Apply forgets that file and
leaves any newer check alone.

Pages relayed from LuCI omit the document wrapper, header, tabs and sign-out,
load `static/luci.css` instead of `static/style.css`, and prefix page URLs in
`href`, `action`, `formaction`, `src` and `data-fragment` attributes and
redirect `Location` headers with the LuCI base. Templates must keep writing
page URLs as `/path`, and a new top-level section needs a node in the LuCI
menu. Buttons and notes carry LuCI `cbi-button-*` and `alert-message`
classes, which only the LuCI theme styles.

`make integration-luci` (CI job **LuCI relay integration**) imports the
pinned OpenWrt 24.10.5 and 25.12.6 arm64 userspaces into Docker, installs
the LuCI files from the tree, starts ubusd, rpcd, uhttpd and the daemon with
the relay socket, and runs
`test/luci/smoke.sh URL ADMIN_PASSWORD VIEWER_USER VIEWER_PASSWORD`. The
smoke test checks pages inside the frame with prefixed links, assets,
fragments and downloads, refusal of `/api`, anonymous and cross-site
requests, a same-site write, and a read-only account that can neither write
nor download the configuration. The run also checks that relay headers on
TCP and a bare LF in a header are refused, wrapped pages carry `no-store`,
the support archive arrives whole with its length, a 9 MB upload gets `413`,
a valid 1 MB configuration checks and applies from the kept copy, and LuCI
reports a killed daemon with `502` and recovers after a restart. Run the
smoke test by hand only against disposable test routers or VMs.

## Control API { #control-api }

The HTTP control API serves local processes. A request whose
`RemoteAddr` is loopback and whose `Host` is `127.0.0.1`, `::1` or `localhost`
(any port) is trusted without a token; a loopback peer with any other `Host`
is treated like a LAN client. The memory gate
(`test/memory/scenario.py`), `make integration` (`test/netns/run.sh`), the
OpenWrt CI smoke test (`test/openwrt/smoke.sh`) and local scripts on the router
rely on this. The installer uses the service controller.
Any `Authorization` header a client still sends is ignored. Every other
client gets `403 local access only` on `/api`, with or without a KeeneticOS
session (`503` while sign-in is unavailable); only `GET /api/session` and
`POST /api/logout` answer browsers, so a signed-in read-only account never
receives subscription URLs, keys or journal entries. The session and logout
endpoints and canonical `GET` and `HEAD` requests under `/static/` skip the
session requirement. The LAN address and cross-origin write checks still apply.
A successful same-origin sign-out form redirects to `/`. JSON callers receive
`{"ok":true}`.

| Method and path | Purpose |
| --- | --- |
| `GET /api/config` | Read the applied configuration, including secrets. |
| `PUT /api/config` | Validate and apply a complete JSON configuration. |
| `GET /api/status` | Read daemon, interception and build status. |
| `GET /api/stats` | Read traffic statistics. Use `series=1` to include history. |
| `GET /api/stats/hosts` | Read per-host traffic, with filters for connection and host. |
| `GET /api/journal/{kind}` | Read retained `routes`, `audit` or `system` entries. |
| `GET /api/diagnostics/tproxy` | Check preliminary TPROXY readiness and whether saved startup is blocked. |
| `POST /api/diagnostics/tproxy/retry` | Retry blocked startup using the saved configuration. [SSH recovery](troubleshooting.md#keenetic-tproxy-apply) |
| `GET /api/session` | Report access and, in KeeneticOS mode, where to sign in. |
| `POST /api/logout` | End the KeeneticOS session. |

The pages handle device discovery, connection validation and import,
subscription management, connectivity checks, diagnostic ZIP downloads and
release updates. Requests to removed routes return a JSON `404` to loopback.

Before it decides on trust, the middleware refuses cross-origin writes with
`403 cross-origin request denied`: any method other than `GET`, `HEAD` and
`OPTIONS` whose `Sec-Fetch-Site` is not `same-origin` or `none`, or whose
`Origin` does not match `Host`. This applies to loopback and KeeneticOS
sessions alike, so a page you visit while an SSH tunnel is open cannot change
settings through it. Clients that send neither header, such as curl and the
test gates, are not affected.

Residual risk: loopback trust cannot tell a local script from a proxy on the
router that relays someone else's request. It trusts a forward proxy
(tinyproxy, xray and the like) that connects from `127.0.0.1` with
`Host: 127.0.0.1:<port>`, and a reverse proxy that forwards to `127.0.0.1` with
a loopback `Host`, such as nginx with `proxy_pass http://127.0.0.1:8086`,
which sends `Host: 127.0.0.1:8086` by default. Whether KeenDNS web-app
publishing in KeeneticOS forwards this way is unverified, so do not publish
the panel port through it. Do not run such proxies next to KeenProxy, or make
them pass the client's own `Host` (nginx `proxy_set_header Host $host`).

The panel token, the `-key` option, trusted networks and `POST /api/login` are
removed. `api.token_file` and `api.no_token_from` are accepted and ignored.
`GET /` opens the server-rendered panel for trusted loopback clients and
signed-in KeeneticOS accounts. Page refusals show the sign-in screen with
`401`, `403` or `503` according to the reason. The control API returns JSON
errors. The journal is available on loopback and in redacted form in the
diagnostic ZIP.

## Preset catalog { #preset-catalog }

The bundled presets come from the stable releases of
[keenproxy-presets](https://github.com/ordo-systems/keenproxy-presets).
`python3 tools/update-presets.py` imports a newer stable release into the
checkout after checking its published digests, `SHA256SUMS` and source lock;
review and merge the import as a normal PR. `--check` changes nothing and fails
when the pin in `internal/catalog/presets.version` is not the highest published
stable release or the vendored catalog, source notes or licenses differ from it.
**Tests and builds** runs the check on PRs that change `version.txt`, and the
release asset job repeats it on the tagged source of a draft release. A repair of
a published release keeps its original pin.

## Configuration schemas and rollback { #config-schema }

New configurations are written with `schema_version: 6`, which allows
top-level domain suffixes such as `ru` in group entries. Schema 5 added
`intercept.ipv6_block` and schema 4 added `intercept.ipv6`. A schema 3, 4 or 5
file loads unchanged; before the first write it is copied byte for byte to
`config.v3.yaml`, `config.v4.yaml` or `config.v5.yaml`, so installing an older
release with the bootstrap restores a file that release reads, including after
adding a `ru` entry, `intercept.ipv6: off` or `intercept.ipv6_block: off`.
Releases 0.15.0 and 0.15.1 read schema 4, 0.15.2 reads schema 5, and 0.16.0,
0.16.1, 0.17.0 and 0.18.0 read schema 6. The optional group field `no_fallback` requires
0.17.0: before downgrading, save those groups with a supported route to remove
the field. Older releases reject it even though the schema version is unchanged.
[0.17.0 rollback guidance](releases/0.17.0.md#upgrade-and-rollback)

- A schema 1 or 2 file loads; its groups move to the schema 3 layout in memory. A group
  that holds every entry of the catalog preset with its name or ID references
  the preset and keeps only its other entries, so no route is lost and the
  group follows later catalog updates; a group missing a preset entry stays
  an own list. The `own-vpn` list that targets the home network's main
  connection targets `vpn`. Other targets are unchanged. Every group gets an
  `id`. Before the first write the file is copied byte for byte to
  `config.v<schema>.yaml`, as for schema 1 below.

- A schema 1 file that still loads is used as is. Before the first write it is
  copied byte for byte to `config.v1.yaml` (mode 0600, never overwritten; a
  timestamped name is used if that file exists). Installer starter files,
  whose only top-level keys are `schema_version`, `lan` and `api`, are not
  backed up.
- A schema 1 or unreadable file that no longer loads is reset in memory at
  startup: `api.listen`, `lan` and the first valid subscription are kept, and
  everything else starts from defaults. When a subscription is kept and the
  `lan.interface` has a private IPv4 address, the reset also adds the `Home`
  network for that subnet: split mode, target `subscription:<id>:auto`,
  `default: profile`, with `provider_rules` on for the kept subscription
  (`Config.RouteHomeThroughSubscription`, shared with the first-run setup).
  Without such an address no network is created. Startup does not change the file. The
  first save copies it byte for byte to `config.v1.yaml` (unless it holds only
  installer starter settings) and then writes the current schema, so an older release can still read its file if the update is
  rolled back before any save, and every restart until then computes the same
  reset. A broken schema 2 or 3 file is not reset. The daemon starts with
  `config.last-good.yaml`, the copy every save keeps, and leaves the file
  untouched until a save, which first keeps it as
  `config.broken.<unix seconds>.yaml`; Overview and **Diagnostics →
  Configuration** report it. Without that copy the daemon does not start.
  Its log names only the files, because the error can quote credentials.
  Run `keenproxy -dry-run -config <path>` on the router to see the error on
  the terminal. `-dry-run` and `--url` use the reset without writing.
- `keenproxy -dry-run` compiles the configuration without subscription nodes
  and without provider rules, because it neither fetches subscriptions nor
  downloads geo files. A subscription target is therefore empty and its
  provider rules are absent in that output, which differs from what the
  running daemon compiles.
- This release's `tools/bootstrap.sh` also snapshots the configuration before
  installing and restores it if the update fails. When the target release
  cannot read the file's schema at all, it atomically switches to the newest
  kept copy of the highest older schema that the target reads
  (`config.v2*.yaml`, then `config.v1*.yaml`) and keeps the newer file as
  `config.v<schema>*.yaml`. A target that reads the file's schema but rejects
  the file is refused and nothing changes. A
  fresh install of this release has no v1 backup, so a rollback to an older
  release is refused at validation and changes nothing.

## Disposable crash and AWG diagnostics

The OpenWrt QEMU crash check selects a ready main daemon through procd and
verifies its PID, starttime, executable and current startup marker before
each signal. Kill, process death, stop and rule/route cleanup are independent
assertions. The disposable `test/ci-v018-crash-awg` workflow runs this test
alongside one independent ARM64 AWG observation with the original load,
timeouts and memory limits. It retains bounded synthetic diagnostics and
does not provide release or real-asset migration acceptance.

## GitHub Pages

The **Documentation** workflow builds and checks both outputs on relevant PRs and pushes. It uploads only `site/`, containing generated documentation. Internal reports, local memories, application source maps, credentials, and Go runtime state are not part of that directory.

Use `make docs-preview` to build and preview this repository's documentation. The hosted documentation is maintained by Ordo Systems. The checked-in Pages workflow deploys from the upstream `main` branch. [Hosted documentation](https://ordo-systems.github.io/keen-proxy/)

The Release workflow builds binaries from the version tag. [Release guide](https://github.com/LokiVPN/keen-proxy/blob/master/RELEASING.md)
