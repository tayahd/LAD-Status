// node --test security.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { analyze, encrypt, decrypt, posture } from './security.mjs';

const feed = (authEvents = [], blocked = [], extra = {}) => ({
  accounts: { count: 1, newThisWeek: 0, withTwoStep: 1, lastSignIn: '2026-12-06T10:00:00Z', unconfirmed: 0 },
  authEvents, refreshes: 12, blocked, rls: [{ tbl: 'items', rls: true }], publicBuckets: [],
  failedSignIns: [], dependencies: { at: '2026-12-06T11:00:00Z', counts: { critical: 0, high: 0, moderate: 1, low: 0 }, items: [], scanned: 285 }, ...extra,
});
const good = { authSettings: { disable_signup: true }, headers: { 'content-security-policy': "frame-ancestors 'none'", 'strict-transport-security': 'x', 'x-content-type-options': 'nosniff', 'referrer-policy': 'x' }, certs: [{ name: 'Website', validTo: '2027-03-01T00:00:00Z' }] };
const now = new Date('2026-12-06T12:00:00Z');

test('encrypts and decrypts', () => {
  const enc = encrypt({ a: 1, s: 'é' }, 'correct horse');
  assert.deepEqual(decrypt(enc, 'correct horse'), { a: 1, s: 'é' });
  assert.throws(() => decrypt(enc, 'wrong'));
  assert.ok(!JSON.stringify(enc).includes('correct'));
});

test('first run learns networks without alerting, and a healthy setup is all clear', () => {
  const { state, fresh } = analyze({ ...good, feed: feed([{ at: '2026-12-05T10:00:00Z', action: 'login', net: 'aaa111' }]) }, null, now);
  assert.equal(fresh.length, 0);
  assert.equal(state.level, 'ok');
  assert.ok(state.networks.aaa111);
  assert.equal(state.kpis.signIns, 1);
  assert.ok(state.posture.every((p) => p.ok));
});

test('later runs alert on a new account, a new network and a burst of turned-away requests', () => {
  const one = analyze({ ...good, feed: feed([{ at: '2026-12-05T10:00:00Z', action: 'login', net: 'aaa111' }]) }, null, now).state;
  const later = new Date('2026-12-06T12:15:00Z');
  const ev = [
    { at: '2026-12-05T10:00:00Z', action: 'login', net: 'aaa111' },
    { at: '2026-12-06T12:05:00Z', action: 'login', net: 'bbb222' },
    { at: '2026-12-06T12:06:00Z', action: 'user_signedup', net: 'ccc333' },
  ];
  const bl = Array.from({ length: 6 }, (_, i) => ({ at: `2026-12-06T12:0${i}:30Z`, source: 'bot-signal', event: 'Alert with a wrong bot key', severity: 'warn', net: 'ddd444' }));
  const { state, fresh } = analyze({ ...good, feed: feed(ev, bl) }, one, later);
  const titles = fresh.map((a) => a.title);
  assert.ok(titles.includes('New account created'));
  assert.ok(titles.includes('Sign-in from a new network'));
  assert.ok(titles.includes('6 requests turned away'));
  assert.equal(state.level, 'alert');
  // the same events don't alert twice
  assert.equal(analyze({ ...good, feed: feed(ev, bl) }, state, new Date('2026-12-06T12:30:00Z')).fresh.length, 0);
});

test('posture catches open sign-ups, RLS off, missing headers and expiring certificates', () => {
  const p = posture({ feed: feed([], [], { rls: [{ tbl: 'items', rls: false }] }), authSettings: { disable_signup: false }, headers: {}, certs: [{ name: 'Website', validTo: '2026-12-10T00:00:00Z' }], now });
  const bad = Object.fromEntries(p.filter((x) => x.ok === false).map((x) => [x.id, x]));
  assert.ok(bad.signup && bad.rls && bad.headers && bad['tls-Website']);
  assert.equal(bad['tls-Website'].severity, 'critical');
  assert.match(bad.rls.detail, /items/);
});

test('spots password guessing and new vulnerabilities', () => {
  const one = analyze({ ...good, feed: feed([{ at: '2026-12-05T10:00:00Z', action: 'login', net: 'aaa111' }]) }, null, now).state;
  const fails = Array.from({ length: 7 }, (_, i) => ({ at: `2026-12-06T12:0${i}:10Z`, net: 'fff999' }));
  const vuln = { at: '2026-12-06T12:10:00Z', counts: { critical: 1, high: 0, moderate: 0, low: 0 }, scanned: 286, items: [{ id: 'GHSA-xxxx', cve: 'CVE-2026-1234', package: 'lodash', severity: 'critical', title: 'Prototype pollution', fix: 'npm audit fix', dev: false }] };
  const { state, fresh } = analyze({ ...good, feed: feed([{ at: '2026-12-05T10:00:00Z', action: 'login', net: 'aaa111' }], [], { failedSignIns: fails, dependencies: vuln }) }, one, new Date('2026-12-06T12:15:00Z'));
  const titles = fresh.map((a) => a.title);
  assert.ok(titles.includes('Possible password guessing'));
  assert.ok(titles.includes('New critical vulnerability in lodash'));
  assert.equal(state.kpis.failedSignIns, 7);
  assert.equal(state.posture.find((p) => p.id === 'deps').ok, false);
  // wrong passwords from earlier runs stay in the week's history after the 24-hour feed moves on
  const next = analyze({ ...good, feed: feed([], [], { failedSignIns: [], dependencies: vuln }) }, state, new Date('2026-12-06T12:30:00Z'));
  assert.equal(next.state.kpis.failedSignIns, 7);
  assert.equal(next.fresh.length, 0);
});
