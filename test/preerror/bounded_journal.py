"""Test-only bounded journals: full coverage and frozen intervals are distinct.

The 16 MiB role budget includes both files, headers, separators and reserves.
A latched full-stream loss can never be repaired by a shorter later record.
"""
from collections import deque
import hashlib
import json

LIMIT = 16 * 1024 * 1024
RESERVE = 64 * 1024
HISTORY = 1024 * 1024
WINDOW_NS = 5_000_000_000
ROW_LIMIT = 8192


def encode(value):
    return (json.dumps(value, separators=(',', ':'), ensure_ascii=True) + '\n').encode('utf-8')


def require(value, message):
    if not value:
        raise ValueError(message)


class Writer:
    """Caller owns the lock and exclusive files; only encoded history is retained."""
    def __init__(self, stream, history, run_id, role, limit=LIMIT,
                 history_limit=HISTORY, reserve=RESERVE, row_cap=300000):
        require(type(run_id) is str and len(run_id) == 64 and all(x in '0123456789abcdef' for x in run_id), 'invalid run identity')
        require(type(limit)is int and 0<limit<=LIMIT and type(history_limit)is int and history_limit<=HISTORY and reserve==RESERVE, 'invalid byte limits')
        require(type(row_cap)is int and 1<=row_cap<=300000, 'invalid row cap')
        require(type(role)is str and role in ('fixture','client','echo','test'), 'invalid journal role')
        require(0 < reserve < history_limit < limit-history_limit, 'invalid byte partitions')
        self.stream, self.history = stream, history
        self.run, self.role = run_id, role
        self.limit, self.history_limit, self.reserve = limit, history_limit, reserve
        self.stream_limit = limit-history_limit
        self.row_cap = row_cap
        self.attempts = self.rows = self.lost = self.used = 0
        self.first_lost = None
        self.hash = hashlib.sha256()
        self.cache = {}
        self.cache_bytes = 0
        self.pending = {}
        self.pending_bytes = 0
        self.metadata_lost = 0
        self.ring = deque()
        self.ring_bytes = self.evicted = self.sample_attempts = 0
        self.first_sample = None
        self.failure = None
        self.terminal = None
        self.closed = False
        self.history_used = 0
        self.freeze_raw = None
        self.header = dict(kind='journal_header', version=2, run_id=run_id, role=role,
                           combined_limit=limit, stream_limit=self.stream_limit,
                           history_limit=history_limit, reserve=reserve, row_cap=row_cap)
        raw = encode(self.header)
        require(len(raw)+reserve < self.stream_limit, 'header exceeds partition')
        self._write(raw)
        self._write_history(encode(dict(self.header, kind='history_header')))

    def _write(self, raw):
        require(self.stream.write(raw) == len(raw), 'short journal write')
        self.used += len(raw)
        self.stream.flush()

    def _write_history(self, raw):
        require(self.history_used+len(raw) <= self.history_limit, 'history byte cap')
        require(self.history.write(raw) == len(raw), 'short history write')
        self.history_used += len(raw)

    def _freeze_history(self):
        """Persist the first failure before cleanup; never overwrite that capture."""
        require(self.freeze_raw is None, 'history already frozen')
        digest = hashlib.sha256()
        for _, raw in self.ring:
            digest.update(raw)
        self.freeze_raw = encode(dict(kind='history_freeze', version=2, run_id=self.run, role=self.role,
            failure=self.failure, first_sample_ns=self.first_sample, evicted=self.evicted,
            sample_attempts=self.sample_attempts, frame_count=len(self.ring),
            frame_bytes=self.ring_bytes, frames_sha256=digest.hexdigest(), window_ns=WINDOW_NS))
        # The remaining half of this reserve is held by connection metadata;
        # the terminal is bounded independently to one ROW_LIMIT record.
        require(len(self.freeze_raw)+len(encode(self.header))+self.reserve//2+ROW_LIMIT+2048 <= self.reserve,
                'history failure reserve exceeded')
        for _, raw in self.ring:
            self._write_history(raw)
        self._write_history(self.freeze_raw)
        self.history.flush()

    def _metadata(self, row, raw):
        key = (row['kind'], row.get('connection', row.get('role')))
        old = self.cache.get(key, b'')
        if old:
            self.metadata_lost += 1
            return
        if self.cache_bytes-len(old)+len(raw) > self.reserve//2:
            self.metadata_lost += 1
            return
        self.cache[key] = raw
        self.cache_bytes += len(raw)-len(old)

    def append(self, row):
        require(not self.closed and self.terminal is None and row.get('run_id') == self.run, 'closed or foreign journal')
        require(row.get('seq') == self.attempts, 'writer sequence changed')
        raw = encode(row)
        self.attempts += 1
        if row['kind'] == 'terminal':
            require(self.terminal is None and len(raw) <= ROW_LIMIT, 'invalid terminal record')
            self.terminal = row
            return
        oversized = len(raw) > ROW_LIMIT
        if not oversized:
            kind = row['kind']
            if kind in ('open', 'mapping', 'close', 'go_binding'):
                self._metadata(row, raw)
            connection = row.get('connection')
            if kind == 'begin':
                previous = self.pending.get(connection, b'')
                if self.pending_bytes-len(previous)+len(raw) > self.reserve//2 or previous:
                    self.metadata_lost += 1
                else:
                    self.pending[connection] = raw
                    self.pending_bytes += len(raw)
            elif kind == 'outcome':
                begin = self.pending.pop(connection, None)
                if begin is not None:
                    self.pending_bytes -= len(begin)
                if row.get('outcome') == 'exception' and row.get('exception') not in ('BlockingIOError', 'InterruptedError') and self.failure is None:
                    self.failure = dict(begin=json.loads(begin) if begin else None, outcome=json.loads(raw))
                    self._freeze_history()
            if kind == 'tcp' and self.failure is None:
                raw_history = encode(dict(row, history_index=self.sample_attempts))
                self.sample_attempts += 1
                at = row.get('finished_ns')
                require(type(at) is int, 'sample time missing')
                if self.first_sample is None:
                    self.first_sample = row['started_ns']
                budget = self.history_limit-self.reserve
                while self.ring and (self.ring_bytes+len(raw_history) > budget or self.ring[0][0] < at-WINDOW_NS):
                    _, removed = self.ring.popleft()
                    self.ring_bytes -= len(removed)
                    self.evicted += 1
                if len(raw_history) <= budget:
                    self.ring.append((at, raw_history))
                    self.ring_bytes += len(raw_history)
                else:
                    self.metadata_lost += 1
        if self.lost or oversized or self.rows >= self.row_cap-1 or self.used+len(raw) > self.stream_limit-self.reserve:
            if self.first_lost is None:
                self.first_lost = row['seq']
            self.lost += 1
            return
        self._write(raw)
        self.hash.update(raw)
        self.rows += 1

    def finish(self):
        require(not self.closed and self.terminal is not None, 'missing terminal record')
        metadata = [json.loads(raw) for raw in self.cache.values()]
        footer = dict(kind='journal_footer', version=2, run_id=self.run, role=self.role,
                      attempts=self.attempts, rows=self.rows, lost=self.lost,
                      first_lost=self.first_lost, metadata_lost=self.metadata_lost,
                      body_sha256=self.hash.hexdigest(), body_bytes=self.used-len(encode(self.header)),
                      terminal=self.terminal, connections=metadata,
                      complete=self.lost == 0 and self.metadata_lost == 0)
        raw = encode(footer)
        require(len(raw) <= self.reserve and self.used+len(raw) <= self.stream_limit, 'completion reserve exceeded')
        self._write(raw)
        if self.freeze_raw is None:
            self._freeze_history()
        capture = json.loads(self.freeze_raw)
        receipt = dict(kind='history_footer', version=2, run_id=self.run, role=self.role,
                       terminal=self.terminal, connections=metadata,
                       first_sample_ns=self.first_sample, evicted=self.evicted, sample_attempts=self.sample_attempts,
                       metadata_lost=self.metadata_lost, full_stream_complete=footer['complete'],
                       frame_count=len(self.ring), frame_bytes=self.ring_bytes,
                       frames_sha256=capture['frames_sha256'],
                       freeze_sha256=hashlib.sha256(self.freeze_raw).hexdigest(), window_ns=WINDOW_NS)
        tail = encode(receipt)
        require(self.history_used-self.ring_bytes+len(tail) <= self.reserve, 'history completion reserve exceeded')
        self._write_history(tail)
        self.history.flush()
        self.closed = True
        return dict(stream_bytes=self.used, history_bytes=self.history_used,
                    combined_bytes=self.used+self.history_used,
                    full_stream_complete=footer['complete'], lost=self.lost)


def envelope(raw, kind):
    require(type(raw) is bytes and raw.endswith(b'\n'), 'incomplete journal tail')
    lines = raw.splitlines(keepends=True)
    require(len(lines) >= 2, 'missing journal completion')
    rows = [json.loads(line) for line in lines]
    header, footer = rows[0], rows[-1]
    require(set(header) == {'kind','version','run_id','role','combined_limit','stream_limit','history_limit','reserve','row_cap'}, 'journal header schema changed')
    require(all(type(header.get(key)) is int and header[key]>0 for key in ('combined_limit','stream_limit','history_limit','reserve','row_cap')), 'invalid journal limits')
    require(header['row_cap']<=300000 and header['reserve']==RESERVE and header['history_limit']<=HISTORY and header['reserve']<header['history_limit']<header['stream_limit'], 'invalid journal partitions')
    require(header.get('kind') == kind+'_header' and footer.get('kind') == kind+'_footer' and
            header.get('version') == footer.get('version') == 2, 'journal envelope changed')
    run = header.get('run_id')
    require(type(run) is str and len(run) == 64 and all(x in '0123456789abcdef' for x in run) and all(type(row)is dict and row.get('run_id') == run for row in rows), 'foreign run identity')
    require(header.get('combined_limit') <= LIMIT and header.get('stream_limit')+header.get('history_limit') == header['combined_limit'], 'journal partitions changed')
    require(len(raw) <= header['stream_limit' if kind == 'journal' else 'history_limit'], 'journal byte limit')
    require(footer.get('role') == header.get('role'), 'foreign role')
    terminal = footer.get('terminal')
    require(type(terminal) is dict and terminal.get('kind') == 'terminal' and terminal.get('run_id') == run, 'missing terminal record')
    for row in footer.get('connections', []):
        require(row.get('run_id') == run, 'foreign connection metadata')
    return rows[1:-1], footer, lines[1:-1]


def read_stream(raw, require_complete=True):
    rows, end, lines = envelope(raw, 'journal')
    require(all(row.get('seq') == i for i, row in enumerate(rows)), 'journal gap or duplicate')
    header=json.loads(raw.split(b'\n',1)[0])
    require(len(rows)+1<=header['row_cap'], 'journal row limit')
    require(end.get('rows') == len(rows) and end.get('body_bytes') == sum(map(len, lines)) and
            end.get('body_sha256') == hashlib.sha256(b''.join(lines)).hexdigest(), 'journal content mismatch')
    require(set(end) == {'kind','version','run_id','role','attempts','rows','lost','first_lost','metadata_lost','body_sha256','body_bytes','terminal','connections','complete'}, 'journal footer schema changed')
    require(all(type(end.get(key))is int and end[key]>=0 for key in ('attempts','rows','lost','metadata_lost','body_bytes')), 'invalid journal counts')
    lost = end.get('lost')
    require(type(lost) is int and lost >= 0 and end.get('attempts') == len(rows)+lost+1 and
            end['terminal'].get('seq') == end['attempts']-1, 'journal counts changed')
    require(end.get('first_lost') == (len(rows) if lost else None), 'journal loss boundary changed')
    complete = lost == 0 and end.get('metadata_lost') == 0
    require(end.get('complete') is complete, 'false journal completeness')
    if require_complete:
        require(complete, 'producer journal overflow')
    return rows+[end['terminal']], end


def read_history(raw):
    rows, end, lines = envelope(raw, 'history')
    require(rows and rows[-1].get('kind')=='history_freeze', 'missing frozen history')
    capture, frozen_raw = rows.pop(), lines.pop()
    require(set(capture)=={'kind','version','run_id','role','failure','first_sample_ns','evicted','sample_attempts','frame_count','frame_bytes','frames_sha256','window_ns'}, 'history freeze schema changed')
    require(set(end) == {'kind','version','run_id','role','terminal','connections','first_sample_ns','evicted','sample_attempts','metadata_lost','full_stream_complete','frame_count','frame_bytes','frames_sha256','freeze_sha256','window_ns'}, 'history footer schema changed')
    require(end.get('freeze_sha256')==hashlib.sha256(frozen_raw).hexdigest(), 'frozen operation content mismatch')
    require(all(capture.get(key)==end.get(key)for key in ('version','run_id','role','first_sample_ns','evicted','sample_attempts','frame_count','frame_bytes','frames_sha256','window_ns')), 'frozen history changed at completion')
    require(all(type(end.get(key))is int and end[key]>=0 for key in ('evicted','sample_attempts','metadata_lost','frame_count','frame_bytes'))and end.get('window_ns')==WINDOW_NS, 'invalid history counts')
    require(end.get('frame_count') == len(rows) and end.get('frame_bytes') == sum(map(len, lines)) and
            end.get('frames_sha256') == hashlib.sha256(b''.join(lines)).hexdigest(), 'history content mismatch')
    require(all(row.get('kind') == 'tcp' for row in rows), 'foreign history event')
    require([row.get('history_index') for row in rows] == list(range(end.get('evicted', -1), end.get('sample_attempts', -2))), 'history sample missing or duplicated')
    seq = [row.get('seq') for row in rows]
    require(all(type(x) is int for x in seq) and seq == sorted(set(seq)), 'history gap order or duplicate')
    # Global sequence gaps include deliberately separate non-TCP events.
    return rows, dict(end, failure=capture['failure'])
