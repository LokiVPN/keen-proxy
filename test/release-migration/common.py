"""Read-only admission for a separately reviewed, CI-only migration branch."""
import os
import subprocess

REPO = 'LokiVPN/keen-proxy'
BASE = '494fb3de927467b69b33022212df307818b3d1fe'
BRANCH = 'refs/heads/test/openwrt-package-migration'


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
