// Personalise the five instances WITHOUT the raw_ecdh_enabled policy.
// Run: node trial/01-personalise.mjs
import { HEM } from '../../hem-sdk-js/hem-sdk.js';
import { URLS, ADMIN, USER } from './instances.mjs';

for (const url of URLS) {
  const hem = new HEM(url);
  const st = await hem.getStatus();
  if (!('inited' in st)) { console.log(`${url}  already personalised`); continue; }
  if (!('time' in st)) await hem.hemCheckin();            // no clock after power-up until a check-in
  const host = new URL(url).hostname;
  const r = await hem.initialize(ADMIN, USER, {
    user: 'KO1 trial', email: 'trial@orchestrator.local', hostname: host, origin: '*',
    trusted_ts: false, trusted_backend: false, allow_keysearch: true,
    ip: '192.168.7.1/24', storage_mode: 0, storage_disk0size: 8388608, dnsd: false,
    policy: [],                                            // no raw_ecdh_enabled, no pubkey_in_* either
  });
  for (let i = 0; i < 20; i++) { const s = await hem.getStatus(); if (!s.format || s.format === 'done') break; await new Promise((r) => setTimeout(r, 500)); }
  console.log(`${url}  personalised  ${Object.keys(r).join(',')}`);
}
