#!/usr/bin/env node
/**
 * ws-diag.mjs - raw WebSocket handshake probe for the DSH web transport.
 */
import net from 'node:net';
import tls from 'node:tls';
import { spawnSync } from 'node:child_process';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';

const b64url = (b) => Buffer.from(b).toString('base64').replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '');
const text = readFileSync(join(homedir(), '.dsh', '.credentials.yaml'), 'utf8');
const secret = Buffer.from(/ {6}secret: (\S+)/u.exec(text)[1].replaceAll('-', '+').replaceAll('_', '/'), 'base64');
const AUTHORITY = '127.0.0.1:61634';
const cookieName = 'dsh-auth-' + b64url(createHash('sha256').update(AUTHORITY).digest());
const issuedAt = Date.now();
const expiresAt = issuedAt + 29 * 86400000;
const body = b64url(Buffer.from(JSON.stringify({ version: 1, authority: AUTHORITY, issuedAt, expiresAt }), 'utf8'));
const cookie = `${cookieName}=v1.${body}.${b64url(createHmac('sha256', secret).update(body).digest())}`;

function handshake({ label, host, port, secure, serverName, path, hostHeader, origin, sendCookie = true, protocol = true }) {
  return new Promise((resolve) => {
    const sock = secure ? tls.connect({ host, port, servername: serverName }) : net.connect({ host, port });
    let buf = '';
    let settled = false;
    const finish = (what) => {
      if (settled) return;
      settled = true;
      try { sock.destroy(); } catch { /* ignore */ }
      resolve(`${label.padEnd(30)} -> ${what}`);
    };
    const timer = setTimeout(() => finish(`TIMEOUT (got ${buf.length}B: ${JSON.stringify(buf.slice(0, 240))})`), 8000);
    sock.on('connect', () => {
      const lines = [
        `GET ${path} HTTP/1.1`,
        `Host: ${hostHeader}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${randomBytes(16).toString('base64')}`,
        'Sec-WebSocket-Version: 13',
      ];
      if (protocol) lines.push('Sec-WebSocket-Protocol: dsh-remote-stream-mux');
      if (origin) lines.push(`Origin: ${origin}`);
      if (sendCookie) lines.push(`Cookie: ${cookie}`);
      sock.write(lines.join('\r\n') + '\r\n\r\n');
    });
    sock.on('data', (d) => {
      buf += d.toString('latin1');
      if (buf.includes('\r\n\r\n')) {
        clearTimeout(timer);
        const status = buf.split('\r\n')[0];
        finish(`${status}  [${buf.length}B]`);
      }
    });
    sock.on('error', (e) => { clearTimeout(timer); finish(`ERR ${e.code ?? e.message}`); });
    sock.on('close', () => { clearTimeout(timer); finish(`CLOSED (got ${JSON.stringify(buf.slice(0, 240))})`); });
  });
}

const P = '/api/remote.mux';
console.log(await handshake({ label: 'upstream 61634 (cookie)', host: '127.0.0.1', port: 61634, secure: false, path: P, hostHeader: AUTHORITY, origin: `http://${AUTHORITY}` }));
console.log(await handshake({ label: 'upstream 61634 (no subprotocol)', host: '127.0.0.1', port: 61634, secure: false, path: P, hostHeader: AUTHORITY, origin: `http://${AUTHORITY}`, protocol: false }));
console.log(await handshake({ label: 'upstream 61634 (no cookie)', host: '127.0.0.1', port: 61634, secure: false, path: P, hostHeader: AUTHORITY, origin: `http://${AUTHORITY}`, sendCookie: false }));
console.log(await handshake({ label: 'proxy 61640 (as browser)', host: '127.0.0.1', port: 61640, secure: false, path: P, hostHeader: '127.0.0.1:61640', origin: 'http://127.0.0.1:61640', sendCookie: false }));

// 公网那一条：域名从 tailscale 现读（或 --fqdn 传入），脚本里不写死真实域名。
const FQDN = (() => {
  const i = process.argv.indexOf('--fqdn');
  if (i !== -1 && process.argv[i + 1]) return process.argv[i + 1];
  try {
    const r = spawnSync('C:\\Program Files\\Tailscale\\tailscale.exe', ['status', '--json'], { encoding: 'utf8' });
    return JSON.parse(r.stdout).Self.DNSName.replace(/\.$/u, '');
  } catch { return undefined; }
})();
if (FQDN) {
  console.log(await handshake({ label: 'public funnel (as browser)', host: FQDN, port: 443, secure: true, serverName: FQDN, path: P, hostHeader: FQDN, origin: `https://${FQDN}`, sendCookie: false }));
}
