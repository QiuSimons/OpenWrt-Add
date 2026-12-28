#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { buildSite } = require('./build');

const ROOT = path.resolve(__dirname, '..', '..');

const MIME = {
	'.html': 'text/html; charset=utf-8',
	'.js': 'application/javascript; charset=utf-8',
	'.css': 'text/css; charset=utf-8',
	'.json': 'application/json; charset=utf-8',
	'.svg': 'image/svg+xml',
	'.png': 'image/png',
	'.webp': 'image/webp',
	'.mp4': 'video/mp4',
	'.webm': 'video/webm',
	'.woff2': 'font/woff2',
	'.ico': 'image/x-icon'
};

function parseArgs(argv) {
	const out = { port: 8141, host: '127.0.0.1', dir: path.join(ROOT, 'dist', 'site'), build: true };
	for (let i = 0; i < argv.length; i++) {
		if (argv[i] === '--port' && argv[i + 1]) out.port = Number(argv[++i]) || 8141;
		else if (argv[i] === '--dir' && argv[i + 1]) out.dir = path.resolve(argv[++i]);
		else if (argv[i] === '--no-build') out.build = false;
	}
	return out;
}

function serveFile(req, res, filePath) {
	const ext = path.extname(filePath).toLowerCase();
	const type = MIME[ext] || 'application/octet-stream';
	const stat = fs.statSync(filePath);
	const headers = {
		'Content-Type': type,
		'Cache-Control': 'no-cache',
		'Accept-Ranges': 'bytes'
	};

	const range = req.headers.range;
	if (range && /^bytes=\d*-\d*$/.test(range)) {
		const parts = range.slice(6).split('-');
		const start = parts[0] ? parseInt(parts[0], 10) : 0;
		const end = parts[1] ? Math.min(parseInt(parts[1], 10), stat.size - 1) : stat.size - 1;
		if (start <= end && start < stat.size) {
			headers['Content-Range'] = 'bytes ' + start + '-' + end + '/' + stat.size;
			headers['Content-Length'] = String(end - start + 1);
			res.writeHead(206, headers);
			if (req.method === 'HEAD') return res.end();
			fs.createReadStream(filePath, { start, end }).pipe(res);
			return;
		}
	}

	headers['Content-Length'] = String(stat.size);
	res.writeHead(200, headers);
	if (req.method === 'HEAD') return res.end();
	fs.createReadStream(filePath).pipe(res);
}

function createServer(dir) {
	const rootResolved = path.resolve(dir);
	return http.createServer((req, res) => {
		if (req.method !== 'GET' && req.method !== 'HEAD') {
			res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
			res.end('Method Not Allowed');
			return;
		}

		const url = new URL(req.url, 'http://127.0.0.1');
		let pathname;
		try { pathname = decodeURIComponent(url.pathname); }
		catch (e) { res.writeHead(400); res.end('Bad Request'); return; }

		const target = path.resolve(rootResolved, '.' + pathname);
		if (target !== rootResolved && !target.startsWith(rootResolved + path.sep)) {
			res.writeHead(403);
			res.end('Forbidden');
			return;
		}

		let stat;
		try { stat = fs.statSync(target); }
		catch (e) {
			res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
			res.end('Not Found: ' + pathname);
			return;
		}

		if (stat.isDirectory()) {
			if (!pathname.endsWith('/')) {
				res.writeHead(301, { Location: pathname + '/' + url.search });
				res.end();
				return;
			}
			const index = path.join(target, 'index.html');
			if (!fs.existsSync(index)) {
				res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
				res.end('Not Found');
				return;
			}
			serveFile(req, res, index);
			return;
		}

		serveFile(req, res, target);
	});
}

if (require.main === module) {
	const cfg = parseArgs(process.argv.slice(2));
	if (cfg.build) buildSite(cfg.dir);
	createServer(cfg.dir).listen(cfg.port, cfg.host, () => {
		console.log('Vantage site preview listening at http://' + cfg.host + ':' + cfg.port + '/');
		console.log('  Landing page: http://' + cfg.host + ':' + cfg.port + '/');
		console.log('  Live demo:    http://' + cfg.host + ':' + cfg.port + '/demo/');
		console.log('  Login demo:   http://' + cfg.host + ':' + cfg.port + '/demo/login.html');
	});
}

module.exports = { createServer };
