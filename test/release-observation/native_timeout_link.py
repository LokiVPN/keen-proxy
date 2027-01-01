"""Compact native timeout joins; no collection, polling or last-active fallback."""
import json
import os
import threading


def identity():
    return os.getpid(), threading.get_native_id()


def key(record):
    task = record['task_identity']
    return 'nt1:%s:%s:%s:%s:%s' % (task['pid'], task['tid'], record['cid'], record['op'], record['at_ns'])


def anchor(record):
    task = record['task_identity']; tcp = record['tcp']
    return dict(owner=[task['pid'], task['tid'], task['starttime']], cid=record['cid'],
                op=record['op'], local=record['local'], peer=record['peer'], cookie=tcp['cookie'],
                tcp_ns=[tcp['snapshot_begin_ns'], tcp['snapshot_end_ns']],
                timeout_ns=record['timeout_ns'])


class NativeTimeoutLink:
    """Reference the retained callback object before native publication, per thread."""
    def __init__(self, events, attempted):
        self.events = events; self.attempted = attempted; self.local = threading.local()

    def bind(self, cid, peer, operation):
        self.local.value = None
        pid, tid = identity()
        records = [r for r in self.events if r['event'] == 'timeout' and r['cid'] == cid]
        if len(records) != 1: raise RuntimeError('native timeout object unavailable or ambiguous')
        record = records[0]; task = record['task_identity']
        latest = self.attempted.get(cid)
        if latest is None: latest = self.attempted.get(str(cid))
        if (task['pid'], task['tid']) != (pid, tid): raise RuntimeError('native timeout owner mismatch')
        if list(peer) != record['peer'] or operation != record['action']: raise RuntimeError('native timeout endpoint or action mismatch')
        if latest is None or latest['op'] != record['op'] or latest['begin_ns'] != record['begin_ns']:
            raise RuntimeError('native timeout latest attempt mismatch')
        self.local.value = dict(id=key(record), **anchor(record))

    def reference(self, peer, operation):
        value = getattr(self.local, 'value', None)
        self.local.value = None
        if value is None or list(peer) != value['peer'] or operation != 'write': return None
        # Only scalar context is duplicated; the callback, TCP and fresh proof stay in their bank.
        return value


def resolve(native, bank):
    """Return the narrow join verdict independently of full CPU/coverage quality."""
    from active_binding import check_timeout_pair
    try:
        ref = native.get('selected_ref')
        if not isinstance(ref, dict): return False, 'missing-native-reference'
        if bank['role'] != 'echo': return False, 'reference-bank-role'
        records = bank['bound_callbacks'] if bank.get('timeout_binding_required') else bank['events']
        objects = [r for r in records if key(r) == ref['id']]
        if not objects: return False, 'missing-reference-object'
        if len(objects) != 1: return False, 'ambiguous-reference-object'
        target = objects[0]
        actual = anchor(target)
        for field in ('owner', 'cid', 'op', 'local', 'peer', 'cookie', 'tcp_ns', 'timeout_ns'):
            if ref[field] != actual[field]: return False, 'reference-'+field
        if target['task_identity']['pid'] != bank['process_id']: return False, 'reference-bank-owner'
        if target['event'] != 'timeout' or target['action'] != native['operation'] or native['operation'] != 'write':
            return False, 'reference-event'
        if native['peer_port'] != target['peer'][1]: return False, 'native-peer'
        if not target['timeout_ns'] <= target['tcp']['snapshot_begin_ns'] <= target['tcp']['snapshot_end_ns'] <= target['at_ns'] <= round(native['at']*1e9):
            return False, 'native-chronology'
        latest = bank['latest_attempted'].get(str(target['cid']))
        if latest is None: latest = bank['latest_attempted'].get(target['cid'])
        if latest is None or latest['op'] != target['op'] or latest['begin_ns'] != target['begin_ns']:
            return False, 'native-latest-attempt'
        begins = [r for r in records if r['event'] == 'begin' and (r['cid'],r['op']) == (target['cid'],target['op'])]
        closes = [r for r in bank['events'] if r['event'] == 'close' and r['cid'] == target['cid']]
        if len(begins) != 1 or len(closes) != 1: return False, 'missing-or-ambiguous-pair'
        if round(native['at']*1e9) >= closes[0]['at_ns']: return False, 'native-after-close'
        proofs = bank['exact_bindings']
        if len({r['id'] for r in proofs}) != len(proofs): return False, 'ambiguous-binding'
        # The retained event must be exactly the callback referenced above, not a neighboring cut.
        events = [r for r in bank['events'] if r['event'] == 'timeout' and key(r) == ref['id']]
        if len(events) != 1 or events[0] != target: return False, 'reference-event-bank'
        return check_timeout_pair(begins[0], target, {r['id']:r for r in proofs},
                                  dict(closes[0], held_retirements=bank['closed']))
    except (KeyError, TypeError, ValueError): return False, 'incomplete-native-reference'


def save_selected(path, value):
    """Use the existing selected serialization/cap once, including link targets."""
    text = json.dumps(value)
    if len(text.encode()) > 16*1024**2: raise RuntimeError('selected receipt cap')
    path.write_text(text)


def gather_native(path, evidence):
    """The same publication copy used by the actual AWG summarizer."""
    if path.stat().st_size > 2*1024**2: raise RuntimeError('native publication over cap')
    value = json.loads(path.read_text())
    from common import save
    save(evidence/'server-active.json', value)
    return value


def gather_journal(bank,evidence):
    """Copy native original bytes before another bank's independent refusal."""
    import shutil
    # The bounded native source is copied intact, never reconstructed from callbacks.
    for name,cap in [('native-writes.jsonl',16*1024**2),('native-writes-manifest.json',2*1024**2)]:
        path=bank/name
        if path.exists():
            if path.stat().st_size>cap:raise RuntimeError('native journal gather over cap')
            shutil.copyfile(path,evidence/name)


def gather_bank(bank, evidence):
    """Preserve existing gather names and both caps; never fall back to a source tree."""
    import shutil
    gather_journal(bank,evidence)
    for path in bank.glob('*.json'):
        if path.stat().st_size > 2*1024**2: raise RuntimeError('checkpoint over cap')
        name = path.name if path.name.endswith('-summary.json') else 'checkpoint-'+path.name
        shutil.copyfile(path, evidence/name)
    summaries = {}
    for role in ('echo','client','resources'):
        for suffix in ('.jsonl','-summary.json'):
            path = bank/(role+suffix)
            if not path.is_file() or path.stat().st_size > 16*1024**2:
                raise RuntimeError('observer evidence unavailable or over cap')
            shutil.copyfile(path, evidence/path.name)
        summaries[role] = json.loads((bank/(role+'-summary.json')).read_text())
    return summaries


def read_gathered(evidence):
    """Read joins only from actual gathered publications; retain each narrow failure."""
    native = json.loads((evidence/'server-active.json').read_text())
    bank = json.loads((evidence/'checkpoint-echo-selected.json').read_text())
    decisions = []
    for event in native['timeouts']:
        ok, reason = resolve(event, bank)
        decisions.append(dict(at=event['at'],peer_port=event['peer_port'],operation=event['operation'],
                              reference=event.get('selected_ref'),accepted=ok,reason=reason))
    return dict(native_timeout_count=native['timeout_count'],decisions=decisions,
                reference_coverage=bool(decisions) and len(decisions)==native['timeout_count'] and
                    all(row['accepted'] for row in decisions),
                global_quality_not_inferred=True)
