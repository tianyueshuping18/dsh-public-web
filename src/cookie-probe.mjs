#!/usr/bin/env node
/**
 * cookie-probe.mjs — 离线签发 DSH Web 的浏览器会话 cookie，验证公网反代可行性。
 *
 * 依据 @deepseek-ai/dsh-client-connection 的 BrowserAuth 实现：
 *   cookie 名 = "dsh-auth-" + base64url(sha256(authority 去端口))
 *   cookie 值 = "v1." + base64url(JSON payload) + "." + base64url(HMAC-SHA256(secret, body))
 *   payload  = { version:1, authority, issuedAt, expiresAt }
 *   authority = http 监听器下 = URL(`http://${Host}`).host
 * secret 存在 $DSH_HOME/.credentials.yaml 的 client-connection/browser-session 记录。
 *
 * 用法：node cookie-probe.mjs [--port 61634] [--host 127.0.0.1]
 */
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';

const argv = process.argv.slice(2);
const arg = (name, fallback) => {
  const i = argv.indexOf(`--${name}`);
  return i === -1 ? fallback : argv[i + 1];
};
const PORT = Number(arg('port', '61634'));
const HOST = arg('host', '127.0.0.1');
const DSH_HOME = process.env.DSH_HOME || join(homedir(), '.dsh');

const b64url = (buf) => Buffer.from(buf).toString('base64').replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '');

/** 极简 YAML 取记录：只认 records -> <key> -> payload -> secret，够用且不引依赖。 */
function readBrowserSessionSecret(file) {
  const text = readFileSync(file, 'utf8');
  const lines = text.split(/\r?\n/u);
  let inRecords = false;
  let currentKey = null;
  let inPayload = false;
  let found = null;
  for (const raw of lines) {
    if (/^records:\s*$/u.test(raw)) { inRecords = true; continue; }
    if (!inRecords) continue;
    if (raw.length > 0 && !/^\s/u.test(raw)) { inRecords = false; continue; }
    const keyMatch = /^ {2}(\S.*):\s*$/u.exec(raw);
    if (keyMatch) {
      currentKey = keyMatch[1];
      inPayload = false;
      continue;
    }
    if (/^ {4}payload:\s*$/u.test(raw)) { inPayload = true; continue; }
    if (/^ {4}\S/u.test(raw)) { inPayload = false; continue; }
    const secretMatch = /^ {6}secret:\s*(\S+)\s*$/u.exec(raw);
    if (inPayload && secretMatch && currentKey) {
      found = { key: currentKey, secret: secretMatch[1] };
    }
  }
  if (!found) throw new Error(`no browser-session secret in ${file}`);
  return found;
}

const credFile = join(DSH_HOME, '.credentials.yaml');
const { key, secret } = readBrowserSessionSecret(credFile);
const secretBytes = Buffer.from(secret.replaceAll('-', '+').replaceAll('_', '/'), 'base64');
console.log(`record key = ${key}`);
console.log(`secret bytes = ${secretBytes.byteLength}`);
if (secretBytes.byteLength !== 32) throw new Error('secret is not 32 bytes');

const authority = new URL(`http://${HOST}:${PORT}`).host;
const cookieName = 'dsh-auth-' + b64url(createHash('sha256').update(authority.replace(/:[0-9]+$/u, '')).digest());
const issuedAt = Date.now();
const expiresAt = issuedAt + 30 * 24 * 3600 * 1000;
const body = b64url(Buffer.from(JSON.stringify({ version: 1, authority, issuedAt, expiresAt }), 'utf8'));
const sig = b64url(createHmac('sha256', secretBytes).update(body).digest());
const cookieValue = `v1.${body}.${sig}`;
console.log(`authority    = ${authority}`);
console.log(`cookie name  = ${cookieName}`);
console.log(`cookie value = ${cookieValue}`);

// 1) 无 cookie：期望 401
const bare = await fetch(`http://${HOST}:${PORT}/`, { redirect: 'manual' });
console.log(`\n[no cookie]  status=${bare.status}`);

// 2) 带 cookie：期望 200 + index.html
const authed = await fetch(`http://${HOST}:${PORT}/`, {
  redirect: 'manual',
  headers: { cookie: `${cookieName}=${cookieValue}`, 'sec-fetch-site': 'same-origin' },
});
const html = await authed.text();
console.log(`[with cookie] status=${authed.status} bytes=${html.length} hasRoot=${/id="root"|id='root'/u.test(html)}`);
console.log(`[with cookie] head: ${html.slice(0, 160).replace(/\s+/gu, ' ')}`);

// 3) /api 同 cookie：期望不是 401
const api = await fetch(`http://${HOST}:${PORT}/api/`, {
  redirect: 'manual',
  headers: {
    cookie: `${cookieName}=${cookieValue}`,
    'sec-fetch-site': 'same-origin',
    origin: `http://${HOST}:${PORT}`,
  },
});
console.log(`[/api + cookie] status=${api.status}`);
