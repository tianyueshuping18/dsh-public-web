#!/usr/bin/env node
/**
 * gate-test.mjs - 验证密码门的完整流程（本地 + 公网）。
 */
import { spawnSync } from 'node:child_process';

const PASSWORD = process.argv[2] ?? '';
// 公网域名从 tailscale 现读，脚本里不写死任何真实域名。
const FQDN = process.argv[3] ?? (() => {
  try {
    const r = spawnSync('C:\\Program Files\\Tailscale\\tailscale.exe', ['status', '--json'], { encoding: 'utf8' });
    return JSON.parse(r.stdout).Self.DNSName.replace(/\.$/u, '');
  } catch { return 'localhost'; }
})();

async function flow(label, base) {
  const out = [];
  const r1 = await fetch(`${base}/`, { redirect: 'manual' });
  const html1 = await r1.text();
  out.push(`1) 未登录 GET /        -> ${r1.status} ${html1.includes('输入访问密码') ? '登录页OK' : '不是登录页: ' + html1.slice(0, 60)}`);

  const r2 = await fetch(`${base}/__gate`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ password: 'wrong-password' }),
  });
  out.push(`2) 错密码 POST /__gate -> ${r2.status}`);

  const r3 = await fetch(`${base}/__gate`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ password: PASSWORD, next: '/' }),
  });
  const setCookie = r3.headers.getSetCookie ? r3.headers.getSetCookie() : [];
  const gate = (setCookie.find((c) => c.startsWith('dsh-gate=')) ?? '').split(';')[0];
  out.push(`3) 对密码 POST /__gate -> ${r3.status} ${gate ? '种了 dsh-gate' : '没种 cookie'}`);

  const r4 = await fetch(`${base}/`, { redirect: 'manual', headers: { cookie: gate } });
  const html4 = await r4.text();
  out.push(`4) 带 gate GET /       -> ${r4.status} ${html4.length}B title=${/<title>(.*?)<\/title>/u.exec(html4)?.[1] ?? ''}`);

  const r5 = await fetch(`${base}/manifest.webmanifest`, { redirect: 'manual' });
  out.push(`5) manifest（免密码）  -> ${r5.status}`);

  console.log(`\n=== ${label} (${base}) ===`);
  for (const line of out) console.log('  ' + line);
  return r4.status === 200 && html4.includes('DeepSeek Harness');
}

const localOk = await flow('本地', 'http://127.0.0.1:61640');
const publicOk = await flow('公网', `https://${FQDN}`);
console.log(`\nRESULT local=${localOk ? 'PASS' : 'FAIL'} public=${publicOk ? 'PASS' : 'FAIL'}`);
