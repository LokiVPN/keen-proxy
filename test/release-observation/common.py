"""Admission shared by this disposable CI branch; never a release gate."""
import json
import os
from pathlib import Path
import re
import subprocess

SOURCE = 'dec54b40de04790aefb36494e8cd32578fa58059'
BRANCH = 'refs/heads/test/ci-v018-awg-confirmation'
DAEMON = '4f884ee9f40e4c3755840dd210c1e845f4cb03d3f9c5850912150971b6a97255'
SERVER = '73e2311fb1a9de804d05752c7efacfe60ac587749c4a9dedd39c1f330c0e297c'


def release_repository():
    """Use the tagged bootstrap's canonical publisher, without a second copy."""
    bootstrap = subprocess.check_output(['git', 'show', SOURCE+':tools/bootstrap.sh'], text=True)
    found = re.findall(r'^releases=https://github\.com/([A-Za-z0-9_.-]+/keen-proxy)/releases$', bootstrap, re.MULTILINE)
    if len(found) != 1:
        raise RuntimeError('canonical tagged release repository is unavailable')
    return found[0]


REPO = release_repository()


def require(value, message):
    if not value:
        raise RuntimeError(message)


def admission():
    """Reject local execution, another repository and edits to release objects."""
    require(os.environ.get('GITHUB_ACTIONS') == 'true' and
            os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted', 'GitHub-hosted CI only')
    require(os.environ.get('GITHUB_REPOSITORY') == REPO and
            os.environ.get('GITHUB_REPOSITORY_ID') == '1467580052' and
            os.environ.get('GITHUB_REF') == BRANCH and
            os.environ.get('GITHUB_EVENT_NAME') == 'push', 'wrong repository, branch or event')
    require(os.environ.get('GITHUB_RUN_ATTEMPT') == '1', 'no repeat diagnostic attempts')
    subprocess.run(['git', 'merge-base', '--is-ancestor', SOURCE, 'HEAD'], check=True)
    changed = subprocess.check_output(['git', 'diff', '--name-status', SOURCE, 'HEAD'], text=True).splitlines()
    for row in changed:
        status, path = row.split('\t', 1)
        require((status == 'A' and (path.startswith('test/release-observation/') or
                path.startswith('test/release-migration/') or
                path == '.github/workflows/release-observation-ci.yml' or
                path == 'test/openwrt/crash.py')) or
                (status == 'M' and path in ['test/openwrt/qemu.py',
                 'docs/en/development.md', 'docs/ru/development.md']),
                'branch must contain only the isolated test overlay and corrected QEMU test/docs')
    require(changed, 'empty test overlay')


def snapshot_source(destination):
    """Use a private exact-source checkout; only fixture copies may be observed."""
    subprocess.run(['git', 'clone', '--quiet', '--shared', '--no-checkout', '.', str(destination)], check=True)
    subprocess.run(['git', '-C', str(destination), 'checkout', '--quiet', '--detach', SOURCE], check=True)


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n')
