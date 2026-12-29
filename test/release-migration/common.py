"""Read-only admission for a separately reviewed, CI-only migration branch."""
import os
import re
import subprocess

BASE = '494fb3de927467b69b33022212df307818b3d1fe'
BRANCH = 'refs/heads/test/openwrt-package-migration'
bootstrap = subprocess.check_output(['git', 'show', BASE+':tools/bootstrap.sh'], text=True)
publishers = re.findall(r'^releases=https://github\.com/([A-Za-z0-9_.-]+/keen-proxy)/releases$', bootstrap, re.MULTILINE)
if len(publishers) != 1:
    raise RuntimeError('canonical tagged release repository is unavailable')
REPO = publishers[0]


def admission():
    expected = {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted',
                'GITHUB_REPOSITORY': REPO, 'GITHUB_REPOSITORY_ID': '1467580052',
                'GITHUB_REF': BRANCH, 'GITHUB_RUN_ATTEMPT': '1'}
    if any(os.environ.get(key) != value for key, value in expected.items()):
        raise RuntimeError('wrong migration CI repository, branch, runner or attempt')
    if os.environ.get('GITHUB_EVENT_NAME') not in ('push', 'workflow_dispatch'):
        raise RuntimeError('wrong migration CI event')
    subprocess.run(['git', 'merge-base', '--is-ancestor', BASE, 'HEAD'], check=True)
    paths = subprocess.check_output(['git', 'diff', '--name-only', BASE, 'HEAD'], text=True).splitlines()
    if not paths or any(not (path.startswith('test/release-migration/') or
                            path == '.github/workflows/package-migration.yml') for path in paths):
        raise RuntimeError('migration branch changed application or unrelated files')
