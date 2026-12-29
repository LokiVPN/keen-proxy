#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Fail closed before VM execution unless the exact official payload is verified."""

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile

REPO_ID = 1467580052
SOURCE = None
TAG_OBJECT = None
DRAFT_ID = None
TAG = 'v0.18.0'
OLD_TAG = 'v0.17.0'
OLD_SOURCE = '554d1356dc1972a0323585f64d207324515c6f10'
OLD_MANIFEST = 'aae31f733fd2e3e102c854939eff274820ac540af11ff6cf81385ac046e15617'
OLD_FILES = ('BUILD_INFO.txt', 'keenproxy_0.17.0_arm64.ipk', 'keenproxy_0.17.0_arm64.apk',
             'keenproxy-linux-arm64', 'keenproxy.openwrt')
TOOLS = ('tools/keenproxy-maintenance.openwrt', 'tools/bootstrap.sh')
from common import admission, REPO


class Rejected(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise Rejected(message)


def api(endpoint):
    result = subprocess.run(['gh', 'api', f'repos/{REPO}/{endpoint}'.rstrip('/')], capture_output=True, check=False)
    require(result.returncode == 0, f'GitHub read failed for {endpoint}; no credential or permission fallback')
    return json.loads(result.stdout)


def paged(endpoint, key):
    values = []
    for page in range(1, 21):
        data = api(f'{endpoint}?per_page=100&page={page}')
        part = data[key] if key else data
        values.extend(part)
        if len(part) < 100:
            return values
    raise Rejected('API pagination budget exceeded')


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def download(endpoint, destination, maximum=4 * 1024**3):
    with destination.open('xb') as out:
        result = subprocess.run(['gh', 'api', '-H', 'Accept: application/octet-stream',
                                 f'repos/{REPO}/{endpoint}'], stdout=out, stderr=subprocess.PIPE)
    require(result.returncode == 0 and 0 < destination.stat().st_size <= maximum,
            'read-only download failed or exceeded its file budget')


def tagged_commit(tag):
    obj = api(f'git/ref/tags/{tag}')['object']
    for _ in range(4):
        if obj['type'] == 'commit':
            return obj['sha']
        require(obj['type'] == 'tag', 'unexpected Git tag object type')
        obj = api(f'git/tags/{obj["sha"]}')['object']
    raise Rejected('tag nesting exceeds budget')


def checksums(path):
    result = {}
    for line in path.read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64}) [ *]([A-Za-z0-9_.+-]+)', line)
        require(match is not None, 'invalid checksum entry')
        digest, name = match.groups()
        require(name not in result, 'duplicate checksum filename')
        result[name] = digest
    require(result and 'SHA256SUMS' not in result, 'invalid checksum manifest')
    return result


def verify_asset(path, metadata):
    require(metadata.get('state') == 'uploaded' and path.stat().st_size == metadata['size'],
            f'asset size/state mismatch: {path.name}')
    digest = 'sha256:' + sha(path)
    require(metadata.get('digest') == digest, f'GitHub digest missing or different: {path.name}')
    return {'name': path.name, 'bytes': path.stat().st_size, 'sha256': digest[7:], 'asset_id': metadata['id']}


def transferred_identity(path, expected_sha, run_id):
    """Accept only complete public metadata from a separately authorized draft read."""
    require(path.is_file() and sha(path) == expected_sha, 'draft identity transfer digest mismatch')
    value = json.loads(path.read_text())
    require(set(value) == {'repo_id','repository','release_run_id','source','tag','fetched_at','release','assets'},
            'draft transfer must contain public identity fields only')
    require(value.get('repo_id') == REPO_ID and value.get('repository') == REPO and
            value.get('release_run_id') == int(run_id) and value.get('source') == SOURCE and
            value.get('tag') == TAG, 'transferred identity repository/run/source mismatch')
    now = dt.datetime.now(dt.timezone.utc)
    fetched = dt.datetime.fromisoformat(value['fetched_at'].replace('Z', '+00:00'))
    require(0 <= (now-fetched).total_seconds() <= 86400, 'transferred identity is stale')
    release = value['release']
    require(set(release) == {'id','target_commitish','tag_name','draft','prerelease'},
            'unexpected transferred release metadata')
    require(release['id'] == DRAFT_ID and release['target_commitish'] == SOURCE and
            release['tag_name'] == TAG and release['draft'] and not release['prerelease'],
            'transferred draft identity mismatch')
    assets = value['assets']
    names = set()
    for asset in assets:
        require(set(asset) == {'id','name','size','digest','state'} and
                re.fullmatch(r'[A-Za-z0-9_.+-]+', asset['name']) is not None and asset['name'] not in names and
                type(asset['id']) is int and asset['id'] > 0 and type(asset['size']) is int and asset['size'] > 0 and
                re.fullmatch(r'sha256:[0-9a-f]{64}', asset['digest']) is not None and asset['state'] == 'uploaded',
                'invalid or duplicate transferred asset metadata')
        names.add(asset['name'])
    require(assets, 'transferred draft has no real assets')
    return release, {a['name']: a for a in assets}


def release(tag, draft, transferred=None):
    # A tag lookup does not expose a draft to read-only credentials.
    values = [value for value in paged('releases', None) if value['tag_name'] == tag]
    if not values and draft and transferred:
        return transferred
    require(len(values) == 1, 'release missing or hidden; provide separately verified draft identity metadata')
    value = values[0]
    require(value['tag_name'] == tag and value['draft'] is draft and not value['prerelease'],
            'unexpected release tag/state')
    assets = paged(f'releases/{value["id"]}/assets', None)
    by_name = {asset['name']: asset for asset in assets}
    require(len(by_name) == len(assets), 'duplicate release asset names')
    return value, by_name


def attestation_policy(values, name, digest, tag, source, invocation=None):
    """Check signed certificate claims after gh's cryptographic verification."""
    for value in values:
        verified = value.get('verificationResult', {})
        cert = verified.get('signature', {}).get('certificate', {})
        if (cert.get('sourceRepositoryIdentifier') != str(REPO_ID) or
            cert.get('sourceRepositoryURI') != 'https://github.com/'+REPO or
            cert.get('sourceRepositoryDigest') != source or
            cert.get('buildSignerDigest') != source or
            cert.get('sourceRepositoryRef') != 'refs/tags/'+tag or
            cert.get('buildSignerURI') != f'https://github.com/{REPO}/.github/workflows/release.yml@refs/tags/{tag}' or
            cert.get('runnerEnvironment') != 'github-hosted' or
            cert.get('issuer') != 'https://token.actions.githubusercontent.com'):
            continue
        if invocation and cert.get('runInvocationURI') != invocation:
            continue
        statement = verified.get('statement', {})
        if statement.get('predicateType') == 'https://slsa.dev/provenance/v1' and any(
                x.get('name') == name and x.get('digest', {}).get('sha256') == digest
                for x in statement.get('subject', [])):
            return True
    return False


def attest(path, tag, source, invocation=None):
    result = subprocess.run(['gh', 'attestation', 'verify', str(path), '--repo', REPO,
        '--signer-workflow', REPO+'/.github/workflows/release.yml', '--signer-digest', source,
        '--source-digest', source, '--source-ref', 'refs/tags/'+tag,
        '--deny-self-hosted-runners', '--format', 'json'], capture_output=True)
    require(result.returncode == 0, 'cryptographic attestation verification failed: '+path.name)
    require(attestation_policy(json.loads(result.stdout), path.name, sha(path), tag, source, invocation),
            'attestation signed identity/run/subject mismatch: '+path.name)


def expected_assets():
    names = {'SHA256SUMS', 'BUILD_INFO.txt', 'keenproxy-source.tar.gz', 'keenproxy-notices.tar.gz',
             'keenproxy.spdx.json', 'install.sh', 'S99keenproxy', 'keenproxy.openwrt'}
    for variant in ['keenproxy', 'keenproxy-lite']:
        names.update(f'{variant}-linux-{arch}' for arch in ['amd64','386','armv5','arm64','mipsle','mipsbe'])
        names.update(f'{variant}_0.18.0_{arch}.{fmt}' for arch in ['amd64','arm64','armv5','mipsle'] for fmt in ['ipk','apk'])
    names.update('luci-app-keenproxy_0.18.0_all.'+fmt for fmt in ['ipk','apk'])
    return names


def source_archive(payload, tools):
    """Check every archived Git object without extracting arbitrary paths."""
    expected = {}
    listing = subprocess.check_output(['git', 'ls-tree', '-r', '-z', SOURCE]).split(b'\0')
    for item in listing:
        if item:
            metadata, name = item.split(b'\t', 1)
            mode, kind, oid = metadata.decode().split()
            require(kind == 'blob', 'source archive contains an unsupported Git object')
            expected[name.decode()] = (mode, oid)
    seen = set()
    prefix = 'keenproxy-0.18.0/'
    with tarfile.open(payload / 'keenproxy-source.tar.gz', 'r:gz') as archive:
        for member in archive:
            require(member.name == prefix[:-1] or member.name.startswith(prefix), 'foreign source root')
            if member.isdir():
                continue
            name = member.name[len(prefix):]
            require(name not in seen and '..' not in PurePosixPath(name).parts, 'unsafe source member')
            seen.add(name)
            if name == '.release-source-files':
                require(member.isfile(), 'invalid source file index')
                index = archive.extractfile(member).read().split(b'\0')
                require({x.decode() for x in index if x} == set(expected), 'source file index mismatch')
                continue
            require(name in expected and member.size <= 64 * 1024**2, 'unexpected source member')
            mode, oid = expected[name]
            if mode == '120000':
                require(member.issym(), 'source symbolic-link type mismatch')
                content = member.linkname.encode()
            else:
                require(member.isfile(), 'unsupported source entry type')
                content = archive.extractfile(member).read()
            original = subprocess.check_output(['git', 'cat-file', 'blob', oid])
            require(content == original, f'source object mismatch: {name}')
            if name in TOOLS:
                (tools / Path(name).name).write_bytes(content)
    require(seen == set(expected) | {'.release-source-files'}, 'incomplete tagged source archive')


def unpack_artifact(archive, payload):
    total = 0
    with zipfile.ZipFile(archive) as source:
        require(len(source.infolist()) < 10000, 'artifact entry budget exceeded')
        seen = set()
        for entry in source.infolist():
            if entry.is_dir() and entry.filename == 'dist/':
                continue
            name = entry.filename.removeprefix('dist/')
            path = PurePosixPath(name)
            require(name and not path.is_absolute() and '..' not in path.parts and '\\' not in name,
                    'unsafe artifact path')
            require(not stat.S_ISLNK(entry.external_attr >> 16), 'artifact symlink refused')
            require(name not in seen, 'duplicate artifact path')
            seen.add(name)
            target = payload.joinpath(*path.parts)
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            total += entry.file_size
            require(total <= 8 * 1024**3, 'unpacked artifact size budget exceeded')
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.open(entry) as src, target.open('xb') as dst:
                shutil.copyfileobj(src, dst)


def verify(work, run_id, transferred=None):
    admission()
    require(re.fullmatch(r'[1-9][0-9]*', run_id) is not None, 'invalid release run ID')
    require(api('')['id'] == REPO_ID, 'repository identity changed')
    run = api(f'actions/runs/{run_id}')
    require(run['status'] == 'completed' and run['conclusion'] == 'success' and run['head_sha'] == SOURCE,
            'Release source or result does not match')
    require(run['event'] == 'workflow_dispatch' and run['head_branch'] == TAG and
            run['path'].split('@')[0] == '.github/workflows/release.yml' and
            run['repository']['id'] == REPO_ID and run['head_repository']['id'] == REPO_ID,
            'not the official tagged Release workflow')
    require(tagged_commit(TAG) == SOURCE and tagged_commit(OLD_TAG) == OLD_SOURCE, 'tag/source identity changed')
    tag_object = api('git/ref/tags/'+TAG)['object']
    require(tag_object['sha'] == TAG_OBJECT and tag_object['type'] == 'tag',
            'annotated release tag object changed')
    jobs = paged(f'actions/runs/{run_id}/attempts/{run["run_attempt"]}/jobs', 'jobs')
    required = ('Tests and builds', 'Network integration', 'Memory regression', 'AWG stress (320 MiB)',
                'AWG stress ARM64 (320 MiB)', 'Router builds')
    for name in required:
        require(any(j['name'] == f'checks / {name}' and j['conclusion'] == 'success' for j in jobs),
                f'tagged check missing or not successful: {name}')
    asset_job = next((j for j in jobs if j['name'] == 'assets'), None)
    require(asset_job is not None and asset_job['conclusion'] == 'success', 'asset job not successful')
    for name in ('AWG 320 stress', 'Memory regression', 'Build router binaries from tagged source'):
        require(any(s['name'] == name and s['conclusion'] == 'success' for s in asset_job['steps']),
                f'asset barrier/build missing or not successful: {name}')
    require(any(j['name'] == 'publish' and j['conclusion'] == 'success' for j in jobs), 'draft attachment job not successful')
    draft, draft_assets = release(TAG, True, transferred)
    require(draft['id'] == DRAFT_ID and draft['target_commitish'] == SOURCE, 'draft identity/source changed')
    if transferred:
        canonical = lambda assets: {name: {key: item[key] for key in ['id','name','size','digest','state']}
                                    for name, item in assets.items()}
        require(canonical(draft_assets) == canonical(transferred[1]), 'visible draft differs from transferred metadata')
    old, old_assets = release(OLD_TAG, False)
    artifacts = paged(f'actions/runs/{run_id}/artifacts', 'artifacts')
    matches = [a for a in artifacts if a['name'] == f'release-payload-{run_id}']
    require(len(matches) == 1, 'exact release-payload artifact missing or ambiguous')
    artifact = matches[0]
    stamp = lambda s: dt.datetime.fromisoformat(s.replace('Z', '+00:00'))
    now = dt.datetime.now(dt.timezone.utc)
    require(not artifact['expired'] and stamp(artifact['expires_at']) > now and
            0 <= (now-stamp(artifact['created_at'])).total_seconds() <= 86400 and
            (stamp(artifact['expires_at'])-stamp(artifact['created_at'])).total_seconds() <= 86700,
            'one-day artifact expired or retention contract changed; no rebuild fallback')
    require(artifact['workflow_run']['id'] == int(run_id) and artifact['workflow_run']['head_sha'] == SOURCE,
            'artifact workflow/source mismatch')
    archive = work / 'official-payload.zip'
    download(f'actions/artifacts/{artifact["id"]}/zip', archive)
    require(artifact.get('digest') == 'sha256:'+sha(archive), 'artifact digest absent or different')
    payload, previous, tools = work/'payload', work/'previous', work/'tools'
    for directory in (payload, previous, tools):
        directory.mkdir()
    unpack_artifact(archive, payload)
    sums = checksums(payload/'SHA256SUMS')
    names = set(sums) | {'SHA256SUMS'}
    require(names == expected_assets(), 'incomplete or unexpected official asset composition')
    require(names == set(draft_assets), 'draft asset set differs from official checksum subjects')
    verified = []
    for name in sorted(names):
        path = payload/name
        if name in sums:
            require(sha(path) == sums[name], f'payload checksum mismatch: {name}')
            attest(path, TAG, SOURCE, f'https://github.com/{REPO}/actions/runs/{run_id}/attempts/{run["run_attempt"]}')
        verified.append(verify_asset(path, draft_assets[name]))
    for file in payload.rglob('*'):
        if file.is_file() and str(file.relative_to(payload)) not in names:
            relative = str(file.relative_to(payload))
            require(relative in ('LICENSE','THIRD_PARTY_NOTICES.md') or relative.startswith('LICENSES/'),
                    'unaccounted artifact file')
            require(file.read_bytes() == subprocess.check_output(['git','show',f'{SOURCE}:{relative}']),
                    'raw notice material differs from tagged source')
    info = (payload/'BUILD_INFO.txt').read_text().splitlines()
    require(info[:2] == [f'Version: {TAG}', f'Commit: {SOURCE}'], 'build identity mismatch')
    source_archive(payload, tools)
    for name in ('SHA256SUMS', *OLD_FILES):
        require(name in old_assets, f'old release asset missing: {name}')
        download(f'releases/assets/{old_assets[name]["id"]}', previous/name)
        verify_asset(previous/name, old_assets[name])
    require(sha(previous/'SHA256SUMS') == OLD_MANIFEST, 'old published checksum manifest changed')
    old_sums = checksums(previous/'SHA256SUMS')
    for name in OLD_FILES:
        require(sha(previous/name) == old_sums[name], f'old asset checksum mismatch: {name}')
        attest(previous/name, OLD_TAG, OLD_SOURCE)
    require((previous/'BUILD_INFO.txt').read_text().splitlines()[:2] ==
            [f'Version: {OLD_TAG}', f'Commit: {OLD_SOURCE}'], 'old build identity mismatch')
    for file in (previous/'keenproxy-linux-arm64', payload/'keenproxy-linux-arm64'):
        header = file.read_bytes()[:20]
        require(header[:6] == b'\x7fELF\x02\x01' and int.from_bytes(header[18:20],'little') == 183,
                'ARM64 binary identity mismatch')
    return {'verified':True,'source':SOURCE,'tag':TAG,'release_run_id':int(run_id),
            'run_attempt':run['run_attempt'],'artifact_id':artifact['id'],'artifact_sha256':sha(archive),
            'draft_release_id':draft['id'],'previous_release_id':old['id'],'assets':verified,
            'previous_manifest_sha256':OLD_MANIFEST,'all_subject_attestations_verified':True,'vm_started':False}


def candidate_identity(inputs):
    """Only a reviewed replacement identity can authorize this unreleased candidate."""
    source, tag_object, release_id = inputs['source'], inputs['tag_object'], inputs['draft_release_id']
    require(isinstance(source, str) and re.fullmatch(r'[0-9a-f]{40}', source) is not None and
            isinstance(tag_object, str) and re.fullmatch(r'[0-9a-f]{40}', tag_object) is not None and
            type(release_id) is int and release_id > 0, 'invalid reviewed candidate identity')
    require(source != 'dec54b40de04790aefb36494e8cd32578fa58059' and
            tag_object != 'd983590a2781c6427eb46b1c1f80cf2633aec911', 'old uncorrected release identity is not admitted')
    return source, tag_object, release_id


def main():
    global SOURCE, TAG_OBJECT, DRAFT_ID
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    args.work.mkdir(exist_ok=False)
    evidence = args.work/'evidence'
    evidence.mkdir()
    admission()
    inputs = json.loads(args.inputs.read_text())
    if any(inputs.get(key) is None for key in ('source', 'tag_object', 'draft_release_id', 'release_run_id')):
        (evidence/'blocked.json').write_text(json.dumps({'status':'BLOCKED','vm_started':False,
            'reason':'No approved successful official Release run and real draft files supplied',
            'release_acceptance':False},indent=2))
        with open(os.environ['GITHUB_OUTPUT'], 'a') as out:
            out.write('ready=false\n')
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as out:
            out.write('### Migration BLOCKED\nNo verified successful Release payload/draft inputs; no VM or substitute files used.\n')
        print('Migration BLOCKED: waiting for verified official Release/draft inputs.')
        return
    try:
        SOURCE, TAG_OBJECT, DRAFT_ID = candidate_identity(inputs)
        run_id = str(inputs['release_run_id'])
        transferred = None
        if inputs.get('draft_identity_file'):
            path = Path(inputs['draft_identity_file'])
            require(path.parent == Path('test/release-migration') and path.name == 'draft-identity.json',
                    'draft metadata transfer must use the dedicated public input file')
            transferred = transferred_identity(path, inputs['draft_identity_sha256'], run_id)
        result = verify(args.work, run_id, transferred)
    except Exception as error:
        (evidence/'verification-failed.json').write_text(json.dumps({'verified':False,'vm_started':False,
            'error':str(error)},indent=2))
        raise
    (evidence/'verified-inputs.json').write_text(json.dumps(result,indent=2))
    with open(os.environ['GITHUB_OUTPUT'], 'a') as out:
        out.write('ready=true\n')
    print('Official payload, draft identity, source and previous release verified; VM execution admitted.')


if __name__ == '__main__':
    main()
