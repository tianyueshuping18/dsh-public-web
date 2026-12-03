#!/usr/bin/env node
/**
 * cdp-gate-test2.mjs - 真浏览器验证「登录一次 -> 能进 -> 刷新 -> 必须重新输密码」。
 */
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';

const URL_TO_OPEN = process.argv[2] ?? 'http://127.0.0.1:61640/';
const PASSWORD = process.argv[3] ?? '';
const PORT = 9600 + Math.floor(Math.random() * 200);
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const PROFILE = `${process.env.TEMP}\\edge-oneshot-${Date.now()}`;

const child = spawn(EDGE, [
  '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
  '--remote-allow-origins=*', `--remote-debugging-port=${PORT}`, `--user-data-dir=${PROFILE}`,
  '--window-size=1280,900', URL_TO_OPEN,
], { stdio: 'ignore' });

let target;
for (let i = 0; i < 60; i++) {
  await sleep(400);
  try {
    const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
    target = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
    if (target) break;
  } catch { /* not up yet */ }
}
if (!target) { console.log('NO_TARGET'); child.kill(); process.exit(1); }

const ws = new WebSocket(target.webSocketDebuggerUrl);
let id = 0;
const pending = new Map();
const send = (method, params = {}) => new Promise((resolve, reject) => {
  const msgId = ++id;
  pending.set(msgId, { resolve, reject });
  ws.send(JSON.stringify({ id: msgId, method, params }));
  setTimeout(() => { if (pending.has(msgId)) { pending.delete(msgId); reject(new Error(`timeout ${method}`)); } }, 25000);
});
ws.addEventListener('message', (e) => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) {
    const { resolve, reject } = pending.get(m.id);
    pending.delete(m.id);
    m.error ? reject(new Error(JSON.stringify(m.error))) : resolve(m.result);
  }
});
await new Promise((r, j) => { ws.addEventListener('open', r, { once: true }); ws.addEventListener('error', j, { once: true }); });
await send('Page.enable');
await send('Runtime.enable');
await sleep(2500);

const ev = async (expr) => (await send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true })).result?.value;
const snap = async (label) => {
  const title = await ev('document.title');
  const hasPw = await ev('!!document.querySelector("input[name=password]")');
  const hasRoot = await ev('!!document.querySelector("#root")');
  console.log(`${label}: title="${title}" 密码框=${hasPw} dsh根=${hasRoot}`);
  return { title, hasPw, hasRoot };
};

const a = await snap('1) 首次打开');

await ev(`(() => {
  const i = document.querySelector('input[name=password]');
  if (!i) return 'no-input';
  i.value = ${JSON.stringify(PASSWORD)};
  document.querySelector('form').submit();
  return 'ok';
})()`);
await sleep(4000);
const b = await snap('2) 提交密码后');

// 刷新用 Page.navigate 更稳：Page.reload 之后 CDP 的执行上下文会重建，
// 旧的 Runtime.evaluate 会挂住直到超时。
await send('Page.navigate', { url: URL_TO_OPEN });
await sleep(1500);
await send('Runtime.enable');
await sleep(3000);
const c = await snap('3) 刷新后');

ws.close();
child.kill();

const pass = a.hasPw && b.hasRoot && c.hasPw;
console.log(`\nRESULT ${pass ? 'PASS' : 'FAIL'}  首次要密码=${a.hasPw} 登录后进DSH=${b.hasRoot} 刷新又要密码=${c.hasPw}`);
process.exit(0);
