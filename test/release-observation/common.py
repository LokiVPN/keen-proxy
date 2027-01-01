"""Admission shared by this disposable CI branch; never a release gate."""
import json
import os
from pathlib import Path
import re
import subprocess

SOURCE = 'de56664399e030650afabb9a75e995e790bf5459'
BRANCH = 'refs/heads/chore/awg-amd64-observation'
PREVIOUS = '25fd5d2f116fc9d644ceefd0efdf0b240abb9efd'
DAEMON = '3b233e1daf4fe83ec218a3fb63509cc69c93d8fd37230aaab38b1a2f4c22701b'
SERVER = '5eff1f3b674d7b8fdbc5d73bd1661e3c5abb4626eb1e22cae52e4db69671f066'


def release_repository():
    """Use the tagged bootstrap's canonical publisher, without a second copy."""
    checkout = Path(__file__).resolve().parents[2]
    bootstrap = subprocess.check_output(['git', '-C', str(checkout), 'show', SOURCE+':tools/bootstrap.sh'], text=True)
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
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
    require(event.get('before') == PREVIOUS and event.get('after') == os.environ.get('GITHUB_SHA') and
            event.get('created') is False and event.get('deleted') is False and event.get('forced') is False,
            'only the single authorized successor push is admitted')
    checkout = Path(__file__).resolve().parents[2]
    require(os.environ.get('GITHUB_WORKSPACE') and
            checkout == Path(os.environ['GITHUB_WORKSPACE']).resolve(), 'admission checkout binding changed')
    git = ['git', '-C', str(checkout)]
    require(Path(subprocess.check_output(git+['rev-parse', '--show-toplevel'], text=True).strip()).resolve() == checkout,
            'admission checkout root changed')
    parents = subprocess.check_output(git+['rev-list', '--parents', '-1', 'HEAD'], text=True).split()
    require(parents == [os.environ.get('GITHUB_SHA'), PREVIOUS], 'diagnostic must directly follow the previous overlay')
    require(subprocess.check_output(git+['show', os.environ['GITHUB_SHA']+':test/release-observation/common.py']) ==
            Path(__file__).read_bytes(), 'admission module differs from the CI commit')
    subprocess.run(git+['merge-base', '--is-ancestor', SOURCE, 'HEAD'], check=True)
    changed = subprocess.check_output(git+['diff', '--name-status', SOURCE, 'HEAD'], text=True).splitlines()
    for row in changed:
        status, path = row.split('\t', 1)
        require(status == 'A' and (path.startswith('test/release-observation/') or
                path == '.github/workflows/amd64-observation.yml'),
                'only the isolated observation overlay may differ from master')
    require(changed, 'empty test overlay')


def snapshot_source(destination):
    """Use a private exact-source checkout; only fixture copies may be observed."""
    subprocess.run(['git', 'clone', '--quiet', '--shared', '--no-checkout', '.', str(destination)], check=True)
    subprocess.run(['git', '-C', str(destination), 'checkout', '--quiet', '--detach', SOURCE], check=True)


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n')
