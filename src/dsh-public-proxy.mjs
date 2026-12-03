#!/usr/bin/env node
/**
 * dsh-public-proxy.mjs - 把本机 DSH Web（127.0.0.1:61634）搬到公网域名背后，并加一道密码门。
 *
 * 两道关卡：
 *   1. 密码门（本文件）：未登录一律看到登录页，输对密码才种 30 天 dsh-gate cookie。
 *      密码来自环境变量 DSH_PUBLIC_PASSWORD，或本机文件 $DSH_HOME/.publish-password。
 *      仓库里永远不存密码。
 *   2. DSH 自己的门：Host/Origin 同源围栏 + 绑 authority 的 dsh-auth cookie。
 *      反代把 Host/Origin 归一成 127.0.0.1:61634，并用本机 secret 离线签 cookie 注入。
 *
 * 环境变量：
 *   DSH_PUBLIC_PORT      本地监听端口（默认 61640）
 *   DSH_PUBLIC_BIND      监听地址（默认 127.0.0.1）
 *   DSH_UPSTREAM_PORT    上游 DSH Web 端口（默认 61634）
 *   DSH_PUBLIC_PASSWORD  访问密码（优先于密码文件；空 = 不启用密码门）
 *   DSH_HOME             DSH 主目录（默认 ~/.dsh）
 */
import http from 'node:http';
import { createHash, createHmac, timingSafeEqual, randomBytes } from 'node:crypto';
import { readFileSync, appendFileSync, mkdirSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { homedir } from 'node:os';

const LISTEN_PORT = Number(process.env.DSH_PUBLIC_PORT || 61640);
const LISTEN_BIND = process.env.DSH_PUBLIC_BIND || '127.0.0.1';
const UPSTREAM_PORT = Number(process.env.DSH_UPSTREAM_PORT || 61634);
const UPSTREAM_HOST = '127.0.0.1';
const AUTHORITY = `${UPSTREAM_HOST}:${UPSTREAM_PORT}`;
const COOKIE_DAYS = 30;
const DSH_HOME = process.env.DSH_HOME || join(homedir(), '.dsh');
const CRED_FILE = join(DSH_HOME, '.credentials.yaml');
const PASSWORD_FILE = join(DSH_HOME, '.publish-password');
const LOG_FILE = join(DSH_HOME, 'logs', 'dsh-public-proxy.log');

mkdirSync(dirname(LOG_FILE), { recursive: true });
// 无控制台启动（wscript SW_HIDE）时 stdout 句柄无效，写它会抛未捕获异常把进程带走。
const HAS_CONSOLE = (() => {
  try { process.stdout.write(''); return true; } catch { return false; }
})();
const log = (msg) => {
  const line = `[${new Date().toISOString()}] ${msg}\n`;
  try { appendFileSync(LOG_FILE, line); } catch { /* logging must never break the proxy */ }
  if (HAS_CONSOLE) { try { process.stdout.write(line); } catch { /* detached console may vanish */ } }
};

const b64url = (buf) => Buffer.from(buf).toString('base64').replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '');

/* ───────────────────────── 密码门 ───────────────────────── */

let pwCache = { at: 0, value: '' };
function readPassword() {
  const now = Date.now();
  if (now - pwCache.at < 1000) return pwCache.value;
  let value = process.env.DSH_PUBLIC_PASSWORD ?? '';
  if (value === '') {
    try { value = readFileSync(PASSWORD_FILE, 'utf8').trim(); } catch { value = ''; }
  }
  pwCache = { at: now, value };
  return value;
}

function gateCookieValue() {
  const password = readPassword();
  if (password === '') return null;
  return b64url(createHmac('sha256', password).update('dsh-gate-v1').digest());
}

/* ───────── 两把钥匙：页面导航用一次性令牌，接口用短期 cookie ─────────
 *
 * 目标（YG 明确要求）：**每一次刷新都必须重新输密码**。
 * 难点：一个页面要几十个请求（HTML + 静态资源 + /api + WebSocket），
 *       如果全部要求「一次一密」，页面根本加载不完。
 *
 * 所以拆成两条路：
 *   1. 页面导航（HTML）—— 必须带一次性 nav token，用掉即废。
 *      登录成功 302 到 `/?s=<token>`，地址栏随后是干净的 `/`；
 *      刷新时 URL 没有 token → 立刻回登录页。这就是「每次刷新都要密码」。
 *   2. /api 与 WebSocket —— 用短期 api cookie（12 小时），让已打开的页面持续可用。
 *      它拿不到页面内容，只能调 RPC。
 *   3. 静态资源（/assets、favicon、manifest）—— 放行，它们是公开前端代码。
 */

const NAV_TTL_MS = 120_000;
const API_COOKIE = 'dsh-key';
const API_TTL_SECONDS = 12 * 3600;
const navTokens = new Map();

function mintNavToken() {
  const token = b64url(randomBytes(24));
  const now = Date.now();
  for (const [k, exp] of navTokens) if (exp <= now) navTokens.delete(k);
  navTokens.set(token, now + NAV_TTL_MS);
  return token;
}

/** 消费一次性 nav token：存在、未过期、且这次是第一次用 → 返回 true。 */
function consumeNavToken(token) {
  const exp = navTokens.get(token);
  if (exp === undefined) return false;
  navTokens.delete(token);
  return exp > Date.now();
}

function apiCookieValue() {
  const password = readPassword();
  if (password === '') return null;
  return b64url(createHmac('sha256', password).update('dsh-api-v1').digest());
}

function apiSetCookie() {
  const value = apiCookieValue();
  if (value === null) return null;
  const expires = new Date(Date.now() + API_TTL_SECONDS * 1000).toUTCString();
  return `${API_COOKIE}=${value}; Max-Age=${API_TTL_SECONDS}; Expires=${expires}; Path=/api; HttpOnly; Secure; SameSite=Lax`;
}

function apiPassed(req) {
  const expected = apiCookieValue();
  if (expected === null) return true;
  const got = parseCookies(req.headers.cookie).get(API_COOKIE);
  if (!got || got.length !== expected.length) return false;
  try { return timingSafeEqual(Buffer.from(got), Buffer.from(expected)); } catch { return false; }
}

function parseCookies(headerValue) {
  const out = new Map();
  if (!headerValue) return out;
  for (const seg of headerValue.split(';')) {
    const at = seg.indexOf('=');
    if (at === -1) continue;
    out.set(seg.slice(0, at).trim(), seg.slice(at + 1).trim());
  }
  return out;
}

function gatePassed(req) {
  const expected = gateCookieValue();
  if (expected === null) return true;
  const got = parseCookies(req.headers.cookie).get('dsh-gate');
  if (!got || got.length !== expected.length) return false;
  try { return timingSafeEqual(Buffer.from(got), Buffer.from(expected)); } catch { return false; }
}

/** 单 IP 防爆破：连错 6 次锁 60 秒。 */
const failures = new Map();
function lockedOut(ip) {
  const rec = failures.get(ip);
  return rec !== undefined && rec.lockedUntil > Date.now();
}
function noteFailure(ip) {
  const rec = failures.get(ip) ?? { count: 0, lockedUntil: 0 };
  rec.count += 1;
  if (rec.count >= 6) { rec.count = 0; rec.lockedUntil = Date.now() + 60_000; log(`gate: lockout ${ip}`); }
  failures.set(ip, rec);
}

/**
 * 全局防爆破：所有 IP 合计连错 8 次就整体冷却，冷却时长翻倍（60s -> 120s -> ... 上限 1h）。
 * 单 IP 限流挡不住换 IP 的扫描器，这一层才是真的。
 */
const globalGuard = { failures: 0, lockedUntil: 0, level: 0 };
function globallyLocked() {
  return globalGuard.lockedUntil > Date.now();
}
function noteGlobalFailure() {
  globalGuard.failures += 1;
  if (globalGuard.failures >= 8) {
    const wait = Math.min(60_000 * 2 ** globalGuard.level, 3_600_000);
    globalGuard.lockedUntil = Date.now() + wait;
    globalGuard.level = Math.min(globalGuard.level + 1, 6);
    globalGuard.failures = 0;
    log(`gate: GLOBAL lockout for ${Math.round(wait / 1000)}s (level ${globalGuard.level})`);
  }
}
function noteSuccess() {
  globalGuard.failures = 0;
  globalGuard.level = 0;
}

/** 可选 IP 白名单：DSH_PUBLIC_ALLOW="1.2.3.,100.64." 之类的前缀，逗号分隔。空 = 不限制。 */
const ALLOW_PREFIXES = (process.env.DSH_PUBLIC_ALLOW ?? '').split(',').map((s) => s.trim()).filter(Boolean);

const LOGIN_HTML = (message) => `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
<title>需要密码</title>
<style>
  :root{color-scheme:dark}
  *{box-sizing:border-box}
  body{margin:0;min-height:100dvh;display:grid;place-items:center;padding:24px;
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
    background:radial-gradient(120% 90% at 50% 0%,#123049 0%,#0b1622 45%,#070d14 100%);color:#e8f1f8}
  .card{width:100%;max-width:380px;background:rgba(16,28,42,.72);border:1px solid rgba(120,190,255,.18);
    border-radius:20px;padding:28px 24px 24px;backdrop-filter:blur(14px);
    box-shadow:0 24px 70px rgba(0,0,0,.55)}
  .logo{display:flex;align-items:center;gap:10px;margin-bottom:22px}
  .dot{width:34px;height:34px;border-radius:11px;display:grid;place-items:center;
    background:linear-gradient(140deg,#1f6feb,#39c5cf);font-size:17px}
  .name{font-size:15px;font-weight:600;letter-spacing:.3px}
  .sub{font-size:12px;color:#7f9bb3;margin-top:2px}
  h1{font-size:17px;margin:0 0 6px;font-weight:600}
  p{margin:0 0 18px;font-size:13px;line-height:1.6;color:#8fa8bd}
  label{display:block;font-size:12px;color:#8fa8bd;margin-bottom:7px}
  input{width:100%;padding:13px 14px;font-size:16px;border-radius:12px;color:#eaf4ff;
    background:rgba(7,14,22,.75);border:1px solid rgba(120,190,255,.22);outline:none;
    transition:border-color .15s,box-shadow .15s}
  input:focus{border-color:#39c5cf;box-shadow:0 0 0 3px rgba(57,197,207,.16)}
  button{width:100%;margin-top:16px;padding:13px;font-size:15px;font-weight:600;border:0;border-radius:12px;
    color:#04202b;background:linear-gradient(140deg,#39c5cf,#1f9fe0);cursor:pointer;
    transition:transform .12s,filter .12s}
  button:active{transform:scale(.985);filter:brightness(1.06)}
  .err{margin-top:14px;font-size:13px;color:#ff9a9a;min-height:18px}
  .foot{margin-top:20px;font-size:11px;color:#5d7891;text-align:center}
</style></head>
<body><div class="card">
  <div class="logo">
    <div class="dot">🐋</div>
    <div><div class="name">DeepSeek Harness</div><div class="sub">私人实例</div></div>
  </div>
  <h1>输入访问密码</h1>
  <p>这台机器上的 DSH 只对持有密码的人开放。<br />每次打开或刷新页面都要重新输入。</p>
  <form method="POST" action="/__gate">
    <label for="p">密码</label>
    <input id="p" name="password" type="password" autocomplete="off"
           inputmode="text" autofocus required />
    <button type="submit">进入</button>
  </form>
  <div class="err">${message}</div>
  <div class="foot">一次性会话 · 刷新即需重新验证</div>
</div></body></html>`;

function sendLogin(res, status = 401, message = '') {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
  });
  res.end(LOGIN_HTML(message));
}

const GATE_PATH = '/__gate';
const PUBLIC_PATHS = new Set(['/manifest.webmanifest', '/favicon.svg', '/favicon-dark.svg']);

function readBody(req, limit = 8192) {
  return new Promise((resolve) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { req.destroy(); resolve(''); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(''));
  });
}

async function handleGate(req, res) {
  const ip = req.socket.remoteAddress ?? 'unknown';

  if (ALLOW_PREFIXES.length > 0 && !ALLOW_PREFIXES.some((prefix) => ip.startsWith(prefix))) {
    log(`gate: blocked ${ip} (not in allow list)`);
    res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end('forbidden\n');
    return true;
  }

  if (globallyLocked()) {
    const wait = Math.max(1, Math.ceil((globalGuard.lockedUntil - Date.now()) / 1000));
    sendLogin(res, 429, `尝试次数过多，请 ${wait} 秒后再试`);
    return true;
  }
  if (lockedOut(ip)) { sendLogin(res, 429, '尝试次数过多，请 1 分钟后再试'); return true; }

  if (req.method === 'POST') {
    const body = await readBody(req);
    const submitted = new URLSearchParams(body).get('password') ?? '';
    const password = readPassword();
    const ok = password !== ''
      && submitted.length === password.length
      && timingSafeEqual(Buffer.from(submitted), Buffer.from(password));
    if (!ok) {
      noteFailure(ip);
      noteGlobalFailure();
      log(`gate: wrong password from ${ip}`);
      // 拖慢爆破：每次失败固定加 400ms 尾巴。
      await new Promise((r) => setTimeout(r, 400));
      sendLogin(res, 401, '密码不对');
      return true;
    }
    failures.delete(ip);
    noteSuccess();
    const nav = mintNavToken();
    const apiCookie = apiSetCookie();
    const headers = {
      location: `/?s=${nav}`,
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
    };
    if (apiCookie !== null) headers['set-cookie'] = apiCookie;
    res.writeHead(303, headers);
    res.end();
    log(`gate: unlocked ${ip} -> / (one-shot nav token issued)`);
    return true;
  }

  log(`gate: 401 ${req.method} ${req.url} cookie=${req.headers.cookie ? 'yes' : 'no'}`);
  sendLogin(res, 401, '');
  return true;
}

/* ─────────────────────── DSH 会话 cookie ─────────────────────── */

let cache = { at: 0, secret: null };
function readSecret() {
  const now = Date.now();
  if (cache.secret && now - cache.at < 1000) return cache.secret;
  const text = readFileSync(CRED_FILE, 'utf8');
  const m = / {6}secret: (\S+)/u.exec(text);
  if (!m) throw new Error('dsh-public-proxy: browser-session secret not found in credentials');
  const bytes = Buffer.from(m[1].replaceAll('-', '+').replaceAll('_', '/'), 'base64');
  if (bytes.byteLength !== 32) throw new Error('dsh-public-proxy: browser-session secret is not 32 bytes');
  cache = { at: now, secret: bytes };
  return bytes;
}

const COOKIE_NAME = 'dsh-auth-' + b64url(createHash('sha256').update(AUTHORITY).digest());
function mintCookie() {
  const secret = readSecret();
  const issuedAt = Date.now();
  const expiresAt = issuedAt + COOKIE_DAYS * 86400000;
  const body = b64url(Buffer.from(JSON.stringify({ version: 1, authority: AUTHORITY, issuedAt, expiresAt }), 'utf8'));
  const sig = b64url(createHmac('sha256', secret).update(body).digest());
  return `${COOKIE_NAME}=v1.${body}.${sig}`;
}

function upstreamHeaders(incoming, extra = {}) {
  const headers = { ...incoming };
  delete headers['sec-fetch-site'];
  headers.host = AUTHORITY;
  if (headers.origin !== undefined) headers.origin = `http://${AUTHORITY}`;
  if (headers.referer !== undefined) {
    try {
      const u = new URL(headers.referer);
      headers.referer = `http://${AUTHORITY}${u.pathname}${u.search}`;
    } catch { delete headers.referer; }
  }
  delete headers['x-forwarded-for'];
  delete headers['x-forwarded-host'];
  delete headers['x-forwarded-proto'];
  delete headers['x-real-ip'];
  return { ...headers, ...extra };
}

/* ───────────────────────── HTTP ───────────────────────── */

const server = http.createServer((req, res) => {
  let url;
  try { url = new URL(req.url ?? '/', 'http://x'); } catch { url = new URL('/', 'http://x'); }
  const path = url.pathname;

  if (path === GATE_PATH) { void handleGate(req, res); return; }

  const isApi = path === '/api' || path.startsWith('/api/');
  const isStatic = PUBLIC_PATHS.has(path) || path.startsWith('/assets/');

  if (isStatic) {
    // 公开前端资源，直接放行（不含任何数据）。
  } else if (isApi) {
    if (!apiPassed(req)) {
      log(`gate: 401 api ${req.method} ${req.url}`);
      res.writeHead(401, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
      res.end('password required\n');
      return;
    }
  } else {
    // 页面导航：只认一次性 nav token，用掉即废 —— 这就是「每次刷新都要输密码」。
    const nav = url.searchParams.get('s');
    if (nav === null || !consumeNavToken(nav)) {
      log(`gate: blocked nav ${req.method} ${req.url} cookie=${req.headers.cookie ? 'yes' : 'no'}`);
      if (req.method === 'GET' || req.method === 'HEAD') { sendLogin(res, 401, ''); return; }
      res.writeHead(401, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
      res.end('password required\n');
      return;
    }
    url.searchParams.delete('s');
    req.url = url.pathname + url.search;
  }

  let cookieHeader = mintCookie();
  if (req.headers.cookie !== undefined && req.headers.cookie.length > 0) cookieHeader = `${req.headers.cookie}; ${mintCookie()}`;
  const headers = upstreamHeaders(req.headers, { cookie: cookieHeader });

  const up = http.request(
    { host: UPSTREAM_HOST, port: UPSTREAM_PORT, path: req.url, method: req.method, headers },
    (upRes) => {
      const out = { ...upRes.headers };
      const upstreamSetCookie = out['set-cookie'];
      delete out['set-cookie'];
      delete out['content-security-policy'];
      const setCookies = [];
      if (upstreamSetCookie !== undefined) {
        for (const item of Array.isArray(upstreamSetCookie) ? upstreamSetCookie : [upstreamSetCookie]) setCookies.push(item);
      }
      setCookies.push(`${mintCookie()}; Max-Age=${COOKIE_DAYS * 86400}; Path=/; HttpOnly; Secure; SameSite=Lax`);
      out['set-cookie'] = setCookies;
      res.writeHead(upRes.statusCode ?? 502, out);
      upRes.pipe(res);
    },
  );
  up.on('error', (error) => {
    log(`upstream error ${req.method} ${req.url}: ${error.message}`);
    if (!res.headersSent) {
      res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
      res.end(`dsh public proxy: upstream unreachable (${error.code ?? 'error'})\n`);
    } else res.destroy();
  });
  req.pipe(up);
});

server.on('upgrade', (req, socket, head) => {
  if (!apiPassed(req)) { socket.destroy(); return; }
  const headers = upstreamHeaders(req.headers, { cookie: `${req.headers.cookie ?? ''}; ${mintCookie()}`.replace(/^; /u, '') });
  const up = http.request({
    host: UPSTREAM_HOST,
    port: UPSTREAM_PORT,
    path: req.url,
    method: req.method,
    headers,
  });
  // http.request 必须显式 end() 才会把请求写到线上；upgrade 分支没有 body 可 pipe。
  up.end();
  up.on('upgrade', (upRes, upSocket, upHead) => {
    let raw = `HTTP/1.1 101 ${upRes.statusMessage ?? 'Switching Protocols'}\r\n`;
    for (let i = 0; i < upRes.rawHeaders.length; i += 2) raw += `${upRes.rawHeaders[i]}: ${upRes.rawHeaders[i + 1]}\r\n`;
    socket.write(`${raw}\r\n`);
    if (upHead !== undefined && upHead.length > 0) socket.write(upHead);
    if (head !== undefined && head.length > 0) upSocket.write(head);
    upSocket.pipe(socket).pipe(upSocket);
    const kill = () => { socket.destroy(); upSocket.destroy(); };
    socket.on('error', kill); upSocket.on('error', kill);
    socket.on('close', kill); upSocket.on('close', kill);
    log(`ws open ${req.url}`);
  });
  up.on('response', (upRes) => {
    let raw = `HTTP/1.1 ${upRes.statusCode} ${upRes.statusMessage}\r\n`;
    for (let i = 0; i < upRes.rawHeaders.length; i += 2) raw += `${upRes.rawHeaders[i]}: ${upRes.rawHeaders[i + 1]}\r\n`;
    socket.write(`${raw}\r\n`);
    upRes.pipe(socket);
  });
  up.on('error', (error) => {
    log(`ws upstream error ${req.url}: ${error.message}`);
    socket.destroy();
  });
});

server.listen(LISTEN_PORT, LISTEN_BIND, () => {
  const gateOn = readPassword() !== '';
  log(`listening on http://${LISTEN_BIND}:${LISTEN_PORT} -> http://${AUTHORITY} (cookie=${COOKIE_NAME}, gate=${gateOn ? 'password' : 'off'})`);
});

// 常驻服务：单个请求出错不许带走整个进程。
process.on('uncaughtException', (error) => log(`uncaught: ${error?.stack ?? String(error)}`));
process.on('unhandledRejection', (error) => log(`unhandledRejection: ${error?.stack ?? String(error)}`));
