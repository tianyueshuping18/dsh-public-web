#!/usr/bin/env node
/**
 * publish.mjs - 把任意本机 Web 端口发布到公网 HTTPS，一条命令。
 *
 * 设计取舍：
 *   - 一个站点占一个 Funnel 端口（443 / 8443 / 10000），不做路径前缀切片。
 *     路径前缀会把页面里的绝对路径 "/assets/x" 打断，除非应用自己支持 base path。
 *   - 反代监听 127.0.0.1，只让 Funnel 从本机来连，不额外对外开端口。
 *   - Host 改写成上游 authority（标准反代行为），顺手绕开大多数同源围栏。
 *   - 需要登录态/cookie 注入的应用（例如 DSH Web），用 dsh-public-proxy.mjs，不是这里。
 *
 * 用法：
 *   node publish.mjs up   --port 8080 [--funnel-port 8443] [--listen 61641] [--name site]
 *   node publish.mjs down --funnel-port 8443
 *   node publish.mjs list
 *   node publish.mjs serve --port 8080 --listen 61641     # 只起反代，不碰 Funnel
 *
 * 环境变量：TAILSCALE_EXE 覆盖 tailscale 路径。
 */
import http from 'node:http';
import { spawnSync } from 'node:child_process';
import { appendFileSync, mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { homedir } from 'node:os';

const TS = process.env.TAILSCALE_EXE || 'C:\\Program Files\\Tailscale\\tailscale.exe';
const STATE_DIR = join(homedir(), '.dsh', 'state', 'publish');
const LOG_DIR = join(homedir(), '.dsh', 'logs');
const STATE_FILE = join(STATE_DIR, 'sites.json');
mkdirSync(STATE_DIR, { recursive: true });
mkdirSync(LOG_DIR, { recursive: true });

const argv = process.argv.slice(2);
const cmd = argv[0];
const flag = (name, fallback) => {
  const i = argv.indexOf(`--${name}`);
  return i === -1 ? fallback : argv[i + 1];
};

const loadSites = () => (existsSync(STATE_FILE) ? JSON.parse(readFileSync(STATE_FILE, 'utf8')) : {});
const saveSites = (sites) => writeFileSync(STATE_FILE, JSON.stringify(sites, null, 2), 'utf8');
const ts = (args) => spawnSync(TS, args, { encoding: 'utf8' });

function fqdn() {
  const r = ts(['status', '--json']);
  if (r.status !== 0) throw new Error(`tailscale status failed: ${r.stderr || r.stdout}`);
  const name = JSON.parse(r.stdout).Self.DNSName;
  return name.replace(/\.$/u, '');
}

function serveTransparent({ port, listen }) {
  const upHost = '127.0.0.1';
  const authority = `${upHost}:${port}`;
  const logFile = join(LOG_DIR, `publish-${listen}.log`);
  const log = (m) => {
    try { appendFileSync(logFile, `[${new Date().toISOString()}] ${m}\n`); } catch { /* never break */ }
  };

  const clean = (incoming) => {
    const h = { ...incoming };
    delete h['sec-fetch-site'];
    h.host = authority;
    if (h.origin !== undefined) h.origin = `http://${authority}`;
    delete h['x-forwarded-for'];
    delete h['x-forwarded-host'];
    delete h['x-forwarded-proto'];
    return h;
  };

  const server = http.createServer((req, res) => {
    const up = http.request({ host: upHost, port, path: req.url, method: req.method, headers: clean(req.headers) }, (ur) => {
      res.writeHead(ur.statusCode ?? 502, ur.headers);
      ur.pipe(res);
    });
    up.on('error', (e) => {
      log(`upstream error ${req.method} ${req.url}: ${e.message}`);
      if (!res.headersSent) { res.writeHead(502, { 'content-type': 'text/plain' }); res.end(`publish: upstream unreachable (${e.code ?? 'error'})\n`); }
      else res.destroy();
    });
    req.pipe(up);
  });

  server.on('upgrade', (req, socket, head) => {
    const up = http.request({ host: upHost, port, path: req.url, method: req.method, headers: clean(req.headers) });
    up.end(); // 必须：否则 upgrade 请求根本不会写到线上
    up.on('upgrade', (ur, upSocket, upHead) => {
      let raw = `HTTP/1.1 101 ${ur.statusMessage ?? 'Switching Protocols'}\r\n`;
      for (let i = 0; i < ur.rawHeaders.length; i += 2) raw += `${ur.rawHeaders[i]}: ${ur.rawHeaders[i + 1]}\r\n`;
      socket.write(`${raw}\r\n`);
      if (upHead?.length) socket.write(upHead);
      if (head?.length) upSocket.write(head);
      upSocket.pipe(socket).pipe(upSocket);
      const kill = () => { socket.destroy(); upSocket.destroy(); };
      socket.on('error', kill); upSocket.on('error', kill);
      socket.on('close', kill); upSocket.on('close', kill);
      log(`ws open ${req.url}`);
    });
    up.on('response', (ur) => {
      let raw = `HTTP/1.1 ${ur.statusCode} ${ur.statusMessage}\r\n`;
      for (let i = 0; i < ur.rawHeaders.length; i += 2) raw += `${ur.rawHeaders[i]}: ${ur.rawHeaders[i + 1]}\r\n`;
      socket.write(`${raw}\r\n`);
      ur.pipe(socket);
    });
    up.on('error', (e) => { log(`ws error ${req.url}: ${e.message}`); socket.destroy(); });
  });

  server.on('error', (e) => log(`server error: ${e.message}`));
  process.on('uncaughtException', (e) => log(`uncaught: ${e?.stack ?? e}`));
  process.on('unhandledRejection', (e) => log(`unhandledRejection: ${e?.stack ?? e}`));

  server.listen(listen, '127.0.0.1', () => log(`listening 127.0.0.1:${listen} -> ${authority}`));
  return server;
}

if (cmd === 'serve') {
  const port = Number(flag('port', 8080));
  const listen = Number(flag('listen', 61641));
  serveTransparent({ port, listen });
} else if (cmd === 'up') {
  const port = Number(flag('port', 8080));
  const listen = Number(flag('listen', 61641));
  const funnelPort = Number(flag('funnel-port', 8443));
  const name = flag('name', `port${port}`);

  // 反代必须常驻：这里只做「告诉你怎么起」，真正拉起用计划任务/隐藏启动器，避免被父进程回收。
  const sites = loadSites();
  sites[name] = { port, listen, funnelPort, updatedAt: new Date().toISOString() };
  saveSites(sites);

  const r = ts(['funnel', '--bg', `--https=${funnelPort}`, `http://127.0.0.1:${listen}`]);
  if (r.status !== 0) {
    console.error(`funnel failed: ${r.stderr || r.stdout}`);
    process.exit(2);
  }
  console.log(r.stdout.trim());
  console.log(`\nsite ${name}: https://${fqdn()}:${funnelPort}/  ->  127.0.0.1:${listen}  ->  127.0.0.1:${port}`);
  console.log(`start the proxy (hidden, survives this shell):`);
  console.log(`  wscript //B "<workspace>\\tools\\run-hidden-exe.vbs" "<node.exe>" "<this file>" serve --port ${port} --listen ${listen}`);
} else if (cmd === 'down') {
  const funnelPort = Number(flag('funnel-port', 8443));
  const r = ts(['funnel', `--https=${funnelPort}`, 'off']);
  console.log(r.stdout.trim() || 'funnel off');
} else if (cmd === 'list') {
  const r = ts(['funnel', 'status']);
  console.log(r.stdout.trim() || '(no funnel config)');
  console.log(JSON.stringify(loadSites(), null, 2));
} else {
  console.log(`usage:
  node publish.mjs serve --port <target> --listen <local>     # transparent proxy only
  node publish.mjs up    --port <target> --listen <local> --funnel-port 443|8443|10000 [--name x]
  node publish.mjs down  --funnel-port 8443
  node publish.mjs list`);
}
