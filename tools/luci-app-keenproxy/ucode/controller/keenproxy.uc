// SPDX-License-Identifier: GPL-3.0-only
//
// LuCI proxy for the KeenProxy management pages.
//
// LuCI authenticates the browser and checks the luci-app-keenproxy ACL before
// it calls action_proxy. The proxy forwards the request to the daemon on
// loopback with the resolved role and a root-only secret, and wraps full pages
// in the active LuCI theme. The daemon renders every page; this file only
// relays bytes.

'use strict';

import * as socket from 'socket';
import { readfile } from 'fs';

const DAEMON_HOST = '127.0.0.1';
// ponytail: fixed port matching the default api.listen; read api.listen from
// config.yaml if operators start moving the panel port.
const DAEMON_PORT = '8086';
const SECRET_FILE = '/var/run/keenproxy/luci.secret';
const TIMEOUT_MS = 60000;
const MAX_BODY = 8 * 1024 * 1024;

// Response headers the browser may see. Everything else stays between the
// proxy and the daemon.
const PASS_HEADERS = [
	'cache-control', 'content-disposition', 'content-language', 'content-type',
	'etag', 'last-modified', 'location', 'set-cookie', 'vary'
];

// The daemon keeps its own cookies (flash messages) under the keenproxy_ prefix.
// LuCI session cookies never leave LuCI.
function daemon_cookies(header) {
	let out = [];

	for (let part in split(header ?? '', ';')) {
		part = trim(part);

		if (index(part, 'keenproxy_') == 0)
			push(out, part);
	}

	return join('; ', out);
}

// Map the LuCI request URI to a daemon path. The overview tab is the
// daemon's home page; the control API is never reachable through LuCI.
function daemon_path(base) {
	let uri = http.getenv('REQUEST_URI') ?? '';
	let query = '';
	let q = index(uri, '?');

	if (q >= 0) {
		query = substr(uri, q);
		uri = substr(uri, 0, q);
	}

	if (index(uri, base) != 0)
		return null;

	let path = substr(uri, length(base));

	if (path == '' || path == '/overview' || path == '/overview/')
		path = '/';

	if (substr(path, 0, 1) != '/' || substr(path, 0, 2) == '//' ||
	    match(path, /^\/api(\/|$)/i) || match(path, /[\r\n ]/))
		return null;

	return path + query;
}

function read_body() {
	let chunks = [], size = 0, chunk;

	while ((chunk = http.input()) != null && chunk != '') {
		size += length(chunk);

		if (size > MAX_BODY)
			return null;

		push(chunks, chunk);
	}

	return join('', chunks);
}

function send_all(sock, data) {
	while (length(data) > 0) {
		let n = sock.send(data);

		if (n == null || n <= 0)
			return false;

		data = substr(data, n);
	}

	return true;
}

// Exchange one HTTP/1.0 request with the daemon. HTTP/1.0 keeps the response
// unchunked and ends it by closing the connection.
function exchange(method, path, headers, body) {
	let sock = socket.connect(DAEMON_HOST, DAEMON_PORT, { socktype: socket.SOCK_STREAM }, TIMEOUT_MS);

	if (!sock)
		return null;

	sock.setopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, { tv_sec: TIMEOUT_MS / 1000, tv_usec: 0 });

	let req = `${method} ${path} HTTP/1.0\r\nHost: ${DAEMON_HOST}:${DAEMON_PORT}\r\n`;

	for (let k, v in headers)
		if (v != null && v != '')
			req += `${k}: ${v}\r\n`;

	req += `Content-Length: ${length(body)}\r\n\r\n`;

	if (!send_all(sock, req + body)) {
		sock.close();
		return null;
	}

	let chunks = [], chunk;

	while ((chunk = sock.recv(65536)) != null && chunk != '')
		push(chunks, chunk);

	sock.close();

	let raw = join('', chunks);
	let split_at = index(raw, '\r\n\r\n');

	if (split_at < 0)
		return null;

	let lines = split(substr(raw, 0, split_at), '\r\n');
	let status = match(lines[0], /^HTTP\/1\.[01] ([0-9]{3}) ?(.*)$/);

	if (!status)
		return null;

	let res = { status: +status[1], message: status[2], headers: [], body: substr(raw, split_at + 4) };

	for (let i = 1; i < length(lines); i++) {
		let kv = match(lines[i], /^([^:]+):[ \t]*(.*)$/);

		if (kv)
			push(res.headers, [ lc(kv[1]), kv[2] ]);
	}

	return res;
}

function header_value(res, name) {
	for (let h in res.headers)
		if (h[0] == name)
			return h[1];

	return null;
}

// Show a LuCI-styled page when the daemon cannot answer.
function render_error(status, text) {
	http.status(status, status == 502 ? 'Bad Gateway' : 'Forbidden');
	include('keenproxy', { body: `<div class="alert-message warning"><p>${entityencode(text)}</p></div>` });
}

function action_proxy() {
	const base = dispatcher.build_url('admin', 'services', 'keenproxy');
	const method = http.getenv('REQUEST_METHOD');
	const path = daemon_path(base);

	if (path == null || !(method in [ 'GET', 'HEAD', 'POST' ]))
		return render_error(403, _('This KeenProxy address is not available in LuCI.'));

	// LuCI's SameSite=strict session cookie already keeps other sites out;
	// a browser Origin that names another host is refused as well. uhttpd
	// passes Origin but not Sec-Fetch-Site to LuCI.
	let origin = http.getenv('HTTP_ORIGIN');

	if (method == 'POST' && origin != null &&
	    replace(origin, /^[A-Za-z][A-Za-z0-9+.-]*:\/\//, '') != http.getenv('HTTP_HOST'))
		return render_error(403, _('Cross-site request refused.'));

	let secret = trim(readfile(SECRET_FILE) ?? '');
	let body = (method == 'POST') ? read_body() : '';

	if (secret == '' || body == null)
		return render_error(502, _('KeenProxy is not running or does not accept LuCI requests. Start the service and reload the page.'));

	let res = exchange(method, path, {
		'Accept': http.getenv('HTTP_ACCEPT'),
		'Accept-Language': dispatcher.lang,
		'Content-Type': http.getenv('CONTENT_TYPE'),
		'Cookie': daemon_cookies(http.getenv('HTTP_COOKIE')),
		'If-None-Match': http.getenv('HTTP_IF_NONE_MATCH'),
		'X-KeenProxy-LuCI-Secret': secret,
		'X-KeenProxy-LuCI-Role': dispatched?.readonly ? 'read' : 'write',
		'X-KeenProxy-LuCI-User': ctx.authuser,
		'X-KeenProxy-LuCI-Session': ctx.authsession,
		'X-KeenProxy-LuCI-Base': base
	}, body);

	if (!res)
		return render_error(502, _('KeenProxy is not running or does not accept LuCI requests. Start the service and reload the page.'));

	http.status(res.status, res.message);

	if (header_value(res, 'x-keenproxy-frame') == 'page') {
		for (let h in res.headers)
			if (h[0] in [ 'set-cookie', 'content-language' ])
				http.header(h[0], h[1]);

		include('keenproxy', { body: res.body });
		return;
	}

	for (let h in res.headers)
		if (h[0] in PASS_HEADERS)
			http.header(h[0], h[1]);

	if (method != 'HEAD')
		print(res.body);
}

// LuCI loads controllers with require(), which takes a returned object.
return { action_proxy };
