# Official-package OpenWrt migration

This isolated branch has read-only GitHub permissions and no build, release-write,
tag or version step. With missing inputs, push runs only contract/language
checks. A reviewed input commit can schedule official-input verification;
a VM starts only after that verifier succeeds. This works on the isolated
branch without adding a temporary workflow to master.

## Candidate admission

inputs.json initially has no candidate source, annotated tag object, draft ID or
Release run ID. Missing inputs report BLOCKED with no VM. Commit actual reviewed
identities only after the owner has decided the tag disposition and the normal
Release workflow has succeeded on the checked candidate. Old dec54b40/d983590a
identities are explicitly inadmissible. Changing targetCommitish alone is invalid.

Admission verifies repository ID 1467580052, source/tag/object, successful tagged
checks and asset-job memory barriers, exact one-day release-payload artifact,
all 38 draft assets, checksum bytes, source archive/tree and signed provenance
for every checksummed subject, bound to the exact official Release invocation.
There is no rebuild or retry-until-green fallback. A hidden draft requires the
existing verifier's hashed, credential-free public identity transfer at
test/release-migration/draft-identity.json, fetched less than a day ago and
containing only approved repository/run/source/tag/release/asset metadata.
No credential or signed download URL reaches the VM.

Published v0.17.0 source and checksum manifest remain pinned to 554d1356 and
aae31f733fd2e3e102c854939eff274820ac540af11ff6cf81385ac046e15617.
Actual IPK, APK, ARM64 executable, controller and BUILD_INFO are downloaded and
verified against public metadata, checksums and signed release provenance.
Neither old nor new application binaries are built by this workflow.

## Native package matrix

| Firmware | Architecture | Package manager |
| --- | --- | --- |
| OpenWrt 24.10.5 | aarch64 | opkg, official full ARM64 IPK |
| OpenWrt 25.12.6 | aarch64 | apk, official full ARM64 APK |

Each pinned VM uses 1 GiB RAM and an owned staging disk. It installs the genuine
old package, verifies installed hashes and ready procd PID/starttime/role/marker,
and exercises synthetic IPv4/IPv6 TCP, UDP and DNS. After candidate-bootstrap
refusal against old installed protocol, it uploads the exact verified candidate
package, invokes the native package manager with original lifecycle hooks, and
checks installed hashes, package-database version, readiness and traffic.
A real package downgrade to v0.17.0 repeats those checks. Local APK files bind
an exact package identity; --allow-untrusted admits unsigned package containers
only after the separate digest/provenance admission succeeds.

The distinct existing maintenance matrix then runs: planned replacement/reverse,
interruption after binary move, retained barrier/backups, blocked participating
traffic with LAN management, same-boot rollback, second interruption, real reboot
with changed boot ID, persistent-backup remount and safe rollback refusal after
volatile ownership loss. There is no emulation reboot skip. Maintenance replacement
is not package-manager upgrade evidence; its fault boundary is not inside opkg/apk.
The bootstrap case executes unmodified candidate bootstrap against old installed
protocol with only downloads redirected to verified bytes, not historical bootstrap.

## Evidence and limits

The crash.py sibling directory is included before importlib loads QEMU. Identity
snapshots use typed procd state and live PID/starttime/executable instead of pidof;
observation errors fail. VM teardown runs in finally. Results are capped at 4 MiB;
only bounded synthetic JSON is uploaded for 14 days. Disks, keys, payloads, configs
and raw private logs remain on the disposable hosted runner.

These are prepared tests, not migration acceptance. Both native package cases
and all recovery phases must pass on the final admitted candidate. Metadata-only
admission, an old-source pass or same-source package install cannot substitute.
This matrix does not certify hardware, minimum-router or long-duration memory,
HTTPS transfers or DNS-leak protection.
