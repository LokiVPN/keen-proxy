// SPDX-License-Identifier: GPL-3.0-only
//
// LuCI relay for the KeenProxy management pages.
//
// LuCI authenticates the browser and checks the luci-app-keenproxy ACL before
// it calls action_proxy. The relay forwards the request to the daemon over a
// Unix socket in a private root directory, adds the role LuCI resolved, and
// wraps full pages in the active LuCI theme. The daemon renders every page;
// this file only validates and relays bytes.

'use strict';

import * as socket from 'socket';
import { lstat, fdopen, mkstemp, open } from 'fs';

const RUN_DIR = '/var/run/keenproxy';
const RELAY_DIR = RUN_DIR + '/luci';
const RELAY_SOCKET = RELAY_DIR + '/relay.sock';
// Held while an archive sits in /tmp: one at a time, whatever the browsers do.
const SPOOL_LOCK = RELAY_DIR + '/spool.lock';

// uhttpd stops a LuCI request 60 s after it starts, whatever it has sent;
// the whole exchange with the daemon must end before that.
const DEADLINE_S = 50;
const MAX_BODY = 8 * 1024 * 1024;	// request bodies (configuration uploads)
const MAX_DRAIN = 64 * 1024 * 1024;	// oversized bodies read and dropped before 413
const MAX_HEAD = 64 * 1024;		// response status line and headers
const MAX_PAGE = 4 * 1024 * 1024;	// HTML pages wrapped in the theme
const MAX_DOWNLOAD = 32 * 1024 * 1024;	// archives spooled to /tmp without a declared length

// The daemon's first path segments; LuCI routes nothing else here.
const SEGMENTS = [ '', 'overview', 'routing', 'devices', 'connections', 'diagnostics',
	'setup', 'fragments', 'updates', 'static' ];

// Response headers the browser may see. Everything else stays between the
// relay and the daemon.
const PASS_HEADERS = [
	'cache-control', 'content-disposition', 'content-language', 'content-type',
	'etag', 'last-modified', 'location', 'set-cookie', 'vary'
];

const NO_STORAGE = 'KeenProxy could not prepare the download in /tmp. Free some space and try again.';
const BUSY = 'Another KeenProxy download is being prepared. Try again in a moment.';
const TOO_LARGE = 'This KeenProxy page is too large to show inside LuCI.';
const NOT_RUNNING = 'KeenProxy is not running or does not accept LuCI requests. Start the service and reload the page.';

// Monotonic second when the request's budget ends; every blocking step
// (connect, send, receive, request body, output) checks what is left.
let deadline = 0;

function left() {
	return deadline - clock(true)[0];
}

// Header values and request targets travel into a raw HTTP request. Accept
// printable ASCII only: a control byte such as a bare LF, which some uhttpd
// releases pass through, would otherwise start a header of its own.
function printable(v) {
	return type(v) == 'string' && match(v, /^[\x20-\x7e]*$/) != null;
}

// The relay directory must be root's alone, so no other user can have
// placed a listener there or can read what LuCI sends.
function trusted_relay() {
	let run = lstat(RUN_DIR), dir = lstat(RELAY_DIR), sock = lstat(RELAY_SOCKET);

	return run?.type == 'directory' && run.uid == 0 && !run.perm.group_write && !run.perm.other_write &&
		dir?.type == 'directory' && dir.uid == 0 &&
		!dir.perm.group_read && !dir.perm.group_write && !dir.perm.group_exec &&
		!dir.perm.other_read && !dir.perm.other_write && !dir.perm.other_exec &&
		sock?.type == 'socket' && sock.uid == 0;
}

// The daemon keeps its own cookies (flash messages) under the keenproxy_
// prefix. LuCI session cookies never leave LuCI.
function daemon_cookies(header) {
	let out = [];

	for (let part in split(header ?? '', ';')) {
		part = trim(part);

		if (match(part, /^keenproxy_[A-Za-z0-9_]+=[A-Za-z0-9._~%+\/=-]*$/))
			push(out, part);
	}

	return join('; ', out);
}

// Map the LuCI request URI to a daemon path. The overview tab is the
// daemon's home page; the control API and unknown sections are never
// forwarded, and dot segments never reach the daemon.
function daemon_path(base) {
	let uri = http.getenv('REQUEST_URI') ?? '';

	if (!match(uri, /^[\x21-\x7e]+$/) || index(uri, base) != 0)
		return null;

	let rest = substr(uri, length(base));
	let q = index(rest, '?');
	let path = (q >= 0) ? substr(rest, 0, q) : rest;
	let query = (q >= 0) ? substr(rest, q) : '';

	if (path == '' || path == '/overview' || path == '/overview/')
		path = '/';

	if (!match(path, /^(\/[A-Za-z0-9._~%!$&'()*+,;=:@-]*)+$/) ||
	    match(path, /\/\.\.?(\/|$)/) || match(path, /\/\//) ||
	    match(query, /#/))
		return null;

	if (!(split(path, '/')[1] in SEGMENTS))
		return null;

	return path + query;
}

// Read the request body. Returns the body, 413 when it is too large, or 408
// when the budget ran out before all of it was read. An oversized body is
// still read and dropped, up to MAX_DRAIN and within the budget: answering
// before the client finished sending makes uhttpd reset the connection, and
// the browser would show a network error instead of the 413 page.
// ponytail: the budget is checked between chunks only; LuCI reads stdin with
// a blocking read and offers no poll, so a client that stalls mid-body is
// bounded by uhttpd (network timeout, 60 s request limit), not by this check.
function read_body() {
	let declared = +(http.getenv('CONTENT_LENGTH') ?? 0);
	let chunks = [], size = 0, chunk;

	while (size <= MAX_DRAIN && left() > 0 && (chunk = http.input()) != null && chunk != '') {
		size += length(chunk);

		if (size <= MAX_BODY && declared <= MAX_BODY)
			push(chunks, chunk);
	}

	if (size > MAX_BODY || declared > MAX_BODY)
		return 413;

	return (size < declared) ? 408 : join('', chunks);
}

// Upstream is one HTTP/1.1 exchange on a fresh socket. The reader buffers
// what it has received and frames the body by Content-Length or chunked
// encoding, so a cut connection is never taken for a complete answer.
function upstream(sock) {
	return {
		sock, buf: '', failed: false,

		fill: function() {
			let wait = left();

			if (wait <= 0)
				return false;

			this.sock.setopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, { tv_sec: wait, tv_usec: 0 });

			let chunk = this.sock.recv(65536);

			if (chunk == null || chunk == '') {
				this.failed = (chunk == null);
				return false;
			}

			this.buf += chunk;
			return true;
		},

		line: function(limit) {
			let at;

			while ((at = index(this.buf, '\r\n')) < 0) {
				if (length(this.buf) > limit || !this.fill())
					return null;
			}

			let line = substr(this.buf, 0, at);
			this.buf = substr(this.buf, at + 2);
			return line;
		},

		take: function(n) {
			while (length(this.buf) < n)
				if (!this.fill())
					return null;

			let out = substr(this.buf, 0, n);
			this.buf = substr(this.buf, n);
			return out;
		},

		// Call emit for each body piece; return false on a truncated body.
		body: function(res, emit) {
			if (res.length != null) {
				let left = res.length;

				while (left > 0) {
					if (this.buf == '' && !this.fill())
						return false;

					let piece = substr(this.buf, 0, left);
					this.buf = substr(this.buf, length(piece));
					left -= length(piece);

					if (emit(piece) === false)
						return false;
				}

				return true;
			}

			while (true) {
				let size = this.line(1024);

				if (size == null || !match(size, /^[0-9A-Fa-f]{1,8}(;.*)?$/))
					return false;

				let n = hex(split(size, ';')[0]);

				if (n == 0)
					return this.line(MAX_HEAD) != null;

				let piece = this.take(n);

				if (piece == null || this.take(2) != '\r\n' || emit(piece) === false)
					return false;
			}
		}
	};
}

function exchange(method, path, headers, body) {
	// A negative timeout means none in ucode; give up instead.
	if (left() <= 0)
		return null;

	let sock = socket.connect({ family: socket.AF_UNIX, path: RELAY_SOCKET }, null, null, min(5, left()) * 1000);

	if (!sock)
		return null;

	// The directory checks already exclude other users; the peer's identity
	// confirms the daemon itself answered before any header is sent.
	if (sock.peercred()?.uid != 0) {
		sock.close();
		return null;
	}


	let req = `${method} ${path} HTTP/1.1\r\nHost: keenproxy\r\nConnection: close\r\n`;

	for (let k, v in headers)
		if (v != null && v != '')
			req += `${k}: ${v}\r\n`;

	req += `Content-Length: ${length(body)}\r\n\r\n${body}`;

	for (let sent = 0; sent < length(req);) {
		let wait = left();

		if (wait <= 0) {
			sock.close();
			return null;
		}

		sock.setopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, { tv_sec: wait, tv_usec: 0 });

		let n = sock.send(substr(req, sent));

		if (n == null || n <= 0) {
			sock.close();
			return null;
		}

		sent += n;
	}

	let up = upstream(sock);
	let status = match(up.line(1024), /^HTTP\/1\.[01] ([0-9]{3}) ?([\x20-\x7e]*)$/);

	if (!status) {
		sock.close();
		return null;
	}

	let res = { up, status: +status[1], message: status[2], headers: [], length: null, chunked: false };
	let size = 0;

	while (true) {
		let line = up.line(MAX_HEAD);

		size += length(line ?? '') + 2;

		if (line == null || size > MAX_HEAD) {
			sock.close();
			return null;
		}

		if (line == '')
			break;

		let kv = match(line, /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([\x20-\x7e]*?)[ \t]*$/);

		if (!kv) {
			sock.close();
			return null;
		}

		let name = lc(kv[1]);

		if (name == 'content-length' && match(kv[2], /^[0-9]{1,10}$/))
			res.length = +kv[2];
		else if (name == 'transfer-encoding')
			res.chunked = (lc(kv[2]) == 'chunked');

		push(res.headers, [ name, kv[2] ]);
	}

	// A bodiless status or HEAD has nothing more to read.
	if (method == 'HEAD' || res.status == 204 || res.status == 304)
		res.length = 0;
	else if (res.length == null && !res.chunked) {
		sock.close();
		return null;
	}

	return res;
}

function header_value(res, name) {
	for (let h in res.headers)
		if (h[0] == name)
			return h[1];

	return null;
}

// Show a LuCI-styled page when the relay or the daemon cannot answer.
function render_error(status, text) {
	const reasons = { '400': 'Bad Request', '403': 'Forbidden', '408': 'Request Timeout', '413': 'Payload Too Large',
		'502': 'Bad Gateway', '503': 'Service Unavailable', '507': 'Insufficient Storage' };

	http.status(status, reasons[`${status}`]);
	http.header('Cache-Control', 'no-store');
	include('keenproxy', { body: `<div class="alert-message warning"><p>${entityencode(text)}</p></div>` });
}

// Read a whole body up to limit. Returns the body, or 'large' or 'cut'.
function read_all(res, limit) {
	let chunks = [], size = 0;
	let complete = res.up.body(res, (piece) => {
		size += length(piece);

		if (size > limit)
			return false;

		push(chunks, piece);
	});

	res.up.sock.close();
	return complete ? { body: join('', chunks) } : (size > limit ? 'large' : 'cut');
}

// Write a CGI response straight to uhttpd. LuCI captures everything a
// controller prints until it returns, so a download would otherwise sit in
// memory whole; the header and the pieces go out as they arrive instead.
function stream_out(res, length, write_body) {
	let out = fdopen(1, 'w');
	let head = `Status: ${res.status} ${res.message}\r\n`;

	for (let h in res.headers)
		if (h[0] in PASS_HEADERS)
			head += `${h[0]}: ${h[1]}\r\n`;

	head += 'X-Content-Type-Options: nosniff\r\n';

	if (length != null)
		head += `Content-Length: ${length}\r\n`;

	out.write(head + '\r\n');
	out.flush();
	// Past the budget the body stops short of its length: the browser
	// reports an incomplete download rather than a damaged file. Writes to
	// uhttpd block while a slow browser drains the pipe; uhttpd's 60 s
	// request limit bounds that wait.
	write_body((piece) => {
		if (left() <= 0)
			return false;

		out.write(piece);
		out.flush();
	});
	http.eoh = true;
}

function action_proxy() {
	deadline = clock(true)[0] + DEADLINE_S;

	const base = dispatcher.build_url('admin', 'services', 'keenproxy');
	const method = http.getenv('REQUEST_METHOD');
	const path = daemon_path(base);
	const readonly = !!dispatched?.readonly;

	if (path == null || !(method in [ 'GET', 'HEAD', 'POST' ]))
		return render_error(403, _('This KeenProxy address is not available in LuCI.'));

	// LuCI's SameSite=strict session cookie already keeps other sites out. A
	// browser Origin must also name this exact origin; uhttpd passes Origin
	// but not Sec-Fetch-Site to LuCI.
	let origin = http.getenv('HTTP_ORIGIN');
	let self = `${http.getenv('HTTPS') == 'on' ? 'https' : 'http'}://${http.getenv('HTTP_HOST')}`;

	if (method == 'POST' && origin != null && origin != self)
		return render_error(403, _('Cross-site request refused.'));

	// The daemon refuses writes from read-only users too; refuse them before
	// LuCI spends time on the body.
	if (method == 'POST' && readonly)
		return render_error(403, _('Your LuCI account can only view KeenProxy.'));

	let headers = {
		'Accept': http.getenv('HTTP_ACCEPT'),
		'Accept-Language': dispatcher.lang,
		'Content-Type': http.getenv('CONTENT_TYPE'),
		'Cookie': daemon_cookies(http.getenv('HTTP_COOKIE')),
		'X-KeenProxy-LuCI-Role': readonly ? 'read' : 'write',
		'X-KeenProxy-LuCI-User': ctx.authuser,
		// The CSRF token LuCI already gives the page binds drafts to the
		// session without handing the session ID itself to the daemon.
		'X-KeenProxy-LuCI-Session': ctx.authtoken,
		'X-KeenProxy-LuCI-Base': base
	};

	for (let k, v in headers)
		if (v != null && !printable(v))
			return render_error(400, _('The request contains characters KeenProxy does not accept.'));

	if (!trusted_relay())
		return render_error(502, _(NOT_RUNNING));

	let body = (method == 'POST') ? read_body() : '';

	if (body == 413)
		return render_error(413, _('The upload is too large for KeenProxy.'));

	if (body == 408)
		return render_error(408, _('The upload did not arrive in time.'));

	let res = exchange(method, path, headers, body);

	if (!res)
		return render_error(502, _(NOT_RUNNING));

	if (header_value(res, 'x-keenproxy-frame') == 'page') {
		let page = read_all(res, MAX_PAGE);

		if (type(page) != 'object')
			return render_error(502, _(page == 'large' ? TOO_LARGE : NOT_RUNNING));

		http.status(res.status, res.message);

		for (let h in res.headers)
			if (h[0] in [ 'set-cookie', 'content-language' ])
				http.header(h[0], h[1]);

		// Pages can show private connection parameters; keep them out of caches.
		http.header('Cache-Control', 'no-store');
		include('keenproxy', { body: page.body });
		return;
	}

	// HEAD carries no body to measure; omit the length rather than send 0.
	if (method == 'HEAD') {
		res.up.sock.close();
		return stream_out(res, null, () => {});
	}

	// A declared length streams through: if the daemon stops early, the
	// browser receives fewer bytes than announced and reports a failed download.
	if (res.length != null) {
		stream_out(res, res.length, (emit) => res.up.body(res, emit));
		res.up.sock.close();
		return;
	}

	// Without a declared length the browser could not tell a cut download
	// from a whole one: spool it to /tmp up to a limit, check the final chunk
	// and the stored size, then send it with its length. One archive at a
	// time may sit in /tmp.
	let lock = open(SPOOL_LOCK, 'w');

	if (!lock) {
		res.up.sock.close();
		return render_error(507, _(NO_STORAGE));
	}

	if (!lock.lock('xn')) {
		lock.close();
		res.up.sock.close();
		return render_error(503, _(BUSY));
	}

	let spool = mkstemp();

	if (!spool) {
		lock.close();
		res.up.sock.close();
		return render_error(507, _(NO_STORAGE));
	}

	let size = 0, stored = true;
	let complete = res.up.body(res, (piece) => {
		size += length(piece);

		if (size > MAX_DOWNLOAD)
			return false;

		if (spool.write(piece) != length(piece)) {
			stored = false;
			return false;
		}
	});

	res.up.sock.close();

	// Seeking flushes the buffer and fails if that fails; the end offset
	// proves every byte reached the file.
	if (complete && stored)
		stored = spool.seek(0, 2) && spool.tell() == size && spool.seek(0);

	if (!complete || !stored) {
		spool.close();
		lock.close();

		if (!stored)
			return render_error(507, _(NO_STORAGE));

		return render_error(502, _(size > MAX_DOWNLOAD ? TOO_LARGE : NOT_RUNNING));
	}

	stream_out(res, size, (emit) => {
		let piece;

		while ((piece = spool.read(65536)) != null && piece != '')
			if (emit(piece) === false)
				break;
	});
	spool.close();
	lock.close();
}

// LuCI loads controllers with require(), which takes a returned object.
return { action_proxy };
