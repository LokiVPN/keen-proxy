# Real-asset migration admission

This disposable CI scenario has no release or write authority. It uses the
separate branch workflow described in `../release-observation/README.md`.
It never rebuilds an application or accepts a failed Release run. With the
initial empty `migration-input.json` it records **BLOCKED**, uploads that
status and starts no VM. That status is not a migration pass.

For a separately authorized continuation, set `release_run_id` in
`test/release-observation/migration-input.json` to an appropriate **successful**
official Release run on tag `v0.18.0` and source
`dec54b40de04790aefb36494e8cd32578fa58059`. The failed run is not hardcoded as
the only source. No automatic retry, rebuild or Release dispatch exists here.
The exact `release-payload-<runID>` must still exist within its original
one-day lifetime. Missing or expired inputs stop admission.

The verifier checks repository ID/name, workflow path/event/tag/source,
every tagged check, both asset-job memory barriers and build step, successful
draft attachment, artifact provenance metadata/digest, all 38 asset names,
SHA256SUMS, sizes and GitHub asset digests. It compares all archived source
objects with the tagged Git tree. Every checksummed subject must pass
cryptographic GitHub attestation verification, including signed repository,
workflow, tag, source, hosted-runner and exact Release invocation claims.
SHA256SUMS itself is bound by the exact artifact and draft metadata; the normal
workflow does not attest that manifest as a subject.

The previous v0.17.0 tag/source and checksum manifest are independently
pinned. Its real ARM64 package, executable, controller and BUILD_INFO are
downloaded and checked against public asset sizes/digests, its manifest and
signed release provenance. No substitute build or two-slots-from-one-source
comparison is accepted.

## Read-only draft visibility

The automatic job token has only read permissions and is confined to the
admission step. No PAT, repository secret, write scope or credential is
passed to the VM or included in artifacts. If this token cannot list the
draft, obtain its public identity metadata through a separately authorized
read, then supply `draft_identity_file` as
`test/release-observation/draft-identity.json` and its SHA256 in
`draft_identity_sha256`. Never copy a token, signed download URL, uploader
profile or raw private API response into that file.

The transfer file contains only these fields:

| Field | Required content |
| --- | --- |
| `repo_id`, `repository` | 1467580052 and the canonical release repository from tagged tools/bootstrap.sh |
| `release_run_id`, `source`, `tag` | Selected successful run, exact source above and v0.18.0 |
| `fetched_at` | UTC ISO timestamp of the authorized read, less than one day old |
| `release` | `id` 486730564, `target_commitish` exact source, `tag_name`, `draft:true`, `prerelease:false` |
| `assets` | Complete list containing only each real asset's `id`, `name`, `size`, `digest`, `state` |

This is an explicit reviewed public input, never a fallback to guessed hashes.
If the draft is visible, live and transferred identities must agree. Independent
official artifact, source and signed-provenance checks still apply to every
file. No migration is admitted by metadata alone.

## VM scenario

After admission only, boot checksum-pinned OpenWrt 24.10.5 ARM64 on a hosted
runner, using 1 GiB RAM and an owned staging disk. The test installs real
v0.17.0, verifies file identities, and sends ordinary synthetic IPv4/IPv6
TCP, UDP and DNS traffic between isolated namespaces. This tests migration,
not minimum-router memory support.

The scenario verifies stock-bootstrap refusal before old files/processes
change, planned maintenance replacement, exact v0.18.0 identity and traffic,
then the reverse replacement to exact v0.17.0. Only the download boundary is
redirected to already verified draft bytes; the bootstrap itself is unchanged.
It interrupts replacement at the file-move boundary, checks the owned barrier
and blocked participating traffic with LAN management retained, performs
same-boot rollback, then repeats the interruption for a **real** reboot with a
changed boot ID. Persistent backups must survive while volatile ownership is
lost, and rollback must refuse without modifying files or process state.
There is no emulation reboot skip, scenario retry or threshold change.

Only bounded synthetic JSON results are uploaded. VM disks, SSH keys, payload
files, environment credentials, configurations and raw private logs remain on
the disposable runner. A VM started by the scenario is stopped in `finally`.
Any failure or missing prerequisite blocks release acceptance; this workflow
cannot grant publication permission.
