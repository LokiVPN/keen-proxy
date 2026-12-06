# Security and sensitive reports

KeenProxy changes router DNS, firewall, and traffic routing. It is experimental, and the repository does not yet promise a supported-version window or security response time.

## Reporting a vulnerability

Do not include exploitable details or secrets in a public issue. Use GitHub private vulnerability reporting if enabled for the repository. If no private reporting channel is published, open a minimal issue asking the maintainer for a private channel without disclosing the vulnerability or credentials. No unverified contact address is implied by this document.

A useful private report includes the affected commit, build tags, router architecture/firmware, minimal synthetic reproduction, impact, and any suggested fix. Share only the data necessary to reproduce the issue.

## Automated checks

Pull requests, `master`, and daily scheduled runs scan reachable Go code and the pinned Go standard library for known vulnerabilities; the daily run also rescans the latest published release. CodeQL analyzes Go and workflow files, and a race-detector job runs the Go tests. New releases publish an SPDX SBOM (`keenproxy.spdx.json`) and build provenance attestations for the files in `SHA256SUMS` ([verify release provenance](docs/en/getting-started.md#verify-release-provenance)). These checks find known issues; they do not certify the absence of vulnerabilities. See [security scanning](docs/en/development.md#security-scanning).

## Protect configuration and access

- Treat configuration GET/export and raw connection profiles as sensitive even after authentication.
- Prefer the [diagnostic ZIP](docs/en/troubleshooting.md#download-the-diagnostic-zip) for support. Follow the guide's privacy checklist before sharing any export.
- The control API under `/api` answers only processes on the router (loopback); browsers sign in through KeeneticOS. Keep the panel port on the LAN, and do not run proxies on the router that relay other clients' requests to `127.0.0.1` (see the [control API](docs/en/development.md#control-api)).
- Preserve SSH access and a recovery path before changing interception or DNS settings.
- Diagnose individual HTTP, HTTPS, data-transfer, and DNS paths separately. A green health badge is not a general security or connectivity guarantee.

Publishing the current source tree does not remove sensitive material from earlier Git commits. Review repository history and any release artifacts before making a repository public.
