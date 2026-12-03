#!/usr/bin/env node
/**
 * gate-test2.mjs - 验证「每次刷新都要重新输密码」。
 *  1) 未登录 GET / -> 401 登录页
 *  2) POST /__gate 正确密码 -> 303 到 /?s=<nav> + dsh-key cookie
 *  3) GET /?s=<nav> -> 200 DSH 页面（nav token 被消费）
 *  4) 再 GET / （模拟刷新，无 s 参数）-> 必须 401 登录页
 *  5) 同一个 nav token 复用 -> 必须失败
 *  6) 带 dsh-key 请求 /api -> 不是 401
 */
const BASE = process.argv[2] ?? 'http://127.0.0.1:61640';
const PASSWORD = process.argv[3] ?? '';

const step = (n, text) => console.log(`${n}) ${text}`);

const r1 = await fetch(`${BASE}/`, { redirect: 'manual' });
const h1 = await r1.text();
step(1, `未登录 GET / -> ${r1.status} ${h1.includes('输入访问密码') ? '登录页OK' : 'NOT-LOGIN-PAGE'}`);

const r2 = await fetch(`${BASE}/__gate`, {
  method: 'POST',
  redirect: 'manual',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ password: PASSWORD }),
});
const cookies = r2.headers.getSetCookie ? r2.headers.getSetCookie() : [];
const apiCookie = (cookies.find((c) => c.startsWith('dsh-key=')) ?? '').split(';')[0];
const loc = r2.headers.get('location') ?? '';
step(2, `POST /__gate -> ${r2.status} location=${loc.slice(0, 28)}… dsh-key=${apiCookie ? 'yes' : 'NO'}`);

const r3 = await fetch(new URL(loc, BASE), { redirect: 'manual' });
const h3 = await r3.text();
step(3, `GET ${loc.slice(0, 20)}… -> ${r3.status} ${h3.length}B title=${/<title>(.*?)<\/title>/u.exec(h3)?.[1] ?? ''}`);

const r4 = await fetch(`${BASE}/`, { redirect: 'manual', headers: { cookie: apiCookie } });
const h4 = await r4.text();
step(4, `刷新 GET / （无 s，带 dsh-key）-> ${r4.status} ${h4.includes('输入访问密码') ? 'LOGIN-PAGE ✔ 需要重新输密码' : 'PASSED-THROUGH ✘ 没要密码'}`);

const r5 = await fetch(new URL(loc, BASE), { redirect: 'manual' });
const h5 = await r5.text();
step(5, `同一 nav token 复用 -> ${r5.status} ${h5.includes('输入访问密码') ? 'LOGIN-PAGE ✔ 已失效' : 'STILL-VALID ✘'}`);

const r6 = await fetch(`${BASE}/api/`, { redirect: 'manual', headers: { cookie: apiCookie } });
step(6, `GET /api/ 带 dsh-key -> ${r6.status}（401 才算拦错）`);

const r7 = await fetch(`${BASE}/assets/index-BXV-oxvX.js`, { redirect: 'manual' });
step(7, `静态资源 /assets/* -> ${r7.status}（应放行）`);

const ok = r4.status === 401 && h4.includes('输入访问密码') && r5.status === 401 && r3.status === 200 && r6.status !== 401;
console.log(`\nRESULT ${ok ? 'PASS' : 'FAIL'}  {刷新要密码:${r4.status === 401} token一次性:${r5.status === 401} 页面可达:${r3.status === 200} api可用:${r6.status !== 401}}`);
