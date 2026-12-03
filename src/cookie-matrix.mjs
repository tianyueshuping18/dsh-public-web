#!/usr/bin/env node
/**
 * cookie-matrix.mjs — 用穷举把「签名到底哪里不匹配」一次测清。
 * 变体维度：authority 拼写 × secret 形式 × cookie 寿命。
 */
import { createHash, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';

const b64url = (buf) => Buffer.from(buf).toString('base64').replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '');

const text = readFileSync(join(homedir(), '.dsh', '.credentials.yaml'), 'utf8');
const m = / {6}secret: (\S+)/u.exec(text);
const secretRaw = m[1];
const secretBytes = Buffer.from(secretRaw.replaceAll('-', '+').replaceAll('_', '/'), 'base64');
console.log(`secretRaw len=${secretRaw.length} hex=${secretBytes.toString('hex').slice(0, 16)}…`);

const authorities = ['127.0.0.1:61634', '127.0.0.1', 'localhost:61634'];
const secretForms = [
  ['bytes', secretBytes],
  ['rawstr', secretRaw],
];
const lives = [1, 7, 29, 30];

const base = 'http://127.0.0.1:61634/';

for (const authority of authorities) {
  for (const [formName, key] of secretForms) {
    for (const days of lives) {
      const name = 'dsh-auth-' + b64url(createHash('sha256').update(authority.replace(/:[0-9]+$/u, '')).digest());
      const issuedAt = Date.now();
      const expiresAt = issuedAt + days * 86400000;
      const body = b64url(Buffer.from(JSON.stringify({ version: 1, authority, issuedAt, expiresAt }), 'utf8'));
      const sig = b64url(createHmac('sha256', key).update(body).digest());
      const value = `v1.${body}.${sig}`;
      const res = await fetch(base, {
        redirect: 'manual',
        headers: { cookie: `${name}=${value}`, 'sec-fetch-site': 'same-origin' },
      });
      const txt = res.status === 200 ? `OK ${(await res.text()).length}B` : `${res.status}`;
      console.log(`authority=${authority.padEnd(16)} secret=${formName.padEnd(6)} days=${String(days).padStart(2)} → ${txt}`);
    }
  }
}
