#!/usr/bin/env node
/**
 * cdp-gate-test.mjs - 用真浏览器验证「登录一次、刷新不再问」。
 * headless Edge + CDP：打开页 -> 填密码 -> 提交 -> 检查 cookie -> 刷新 -> 再检查。
 */
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';

const URL_TO_OPEN = process.argv[2] ?? 'http://127.0.0.1:61640/';
const PASSWORD = process.argv[3] ?? '';
const PORT = 9400 + Math.floor(Math.random() * 200);
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const PROFILE = `${process.env.TEMP}\\edge-gate-${Date.now()}`;

const child = spawn(EDGE, [
  '--headless=new',
  '--disable-gpu',
  '--no-first-run',
  '--no-default-browser-check',
  '--remote-allow-origins=*',
  `--remote-debugging-port=${PORT}`,
  `--user-data-dir=${PROFILE}`,
  '--window-size=1280,900',
  URL_TO_OPEN,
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
await send('Network.enable');
await sleep(2500);

const ev = async (expr) => (await send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true })).result?.value;

console.log('1) 首次打开 title =', await ev('document.title'));
console.log('   有密码框 =', await ev('!!document.querySelector("input[name=password]")'));

await ev(`(() => {
  const i = document.querySelector('input[name=password]');
  if (!i) return 'no-input';
  i.value = ${JSON.stringify(PASSWORD)};
  document.querySelector('form').submit();
  return 'submitted';
})()`);
await sleep(3500);

console.log('2) 登录后 title =', await ev('document.title'));
console.log('   有密码框 =', await ev('!!document.querySelector("input[name=password]")'));
const cookies1 = await send('Network.getAllCookies');
const gate1 = (cookies1.cookies ?? []).filter((c) => c.name === 'dsh-gate');
console.log('   dsh-gate cookie =', gate1.map((c) => `${c.domain}${c.path} secure=${c.secure} sameSite=${c.sameSite} expires=${c.expires}`).join(' | ') || 'NONE');

await send('Page.reload', { ignoreCache: true });
await sleep(3500);
console.log('3) 刷新后 title =', await ev('document.title'));
console.log('   有密码框 =', await ev('!!document.querySelector("input[name=password]")'));
const cookies2 = await send('Network.getAllCookies');
console.log('   cookie 总数 =', (cookies2.cookies ?? []).length, '| dsh-gate =', (cookies2.cookies ?? []).filter((c) => c.name === 'dsh-gate').length);

ws.close();
child.kill();
process.exit(0);
