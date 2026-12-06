// LAD Status: Security tab. Runs from monitor.mjs every 15 minutes.
//
// Collects LAD's security picture, works out what changed since the last run, pushes an
// alert for anything that needs you, and saves the result to security.json ENCRYPTED with
// SECURITY_PASSPHRASE (AES-256-GCM, key from PBKDF2-SHA256). This repository is public, so
// nothing readable ever lands in it: the Security tab asks for the passphrase and decrypts
// in your browser. Networks are one-way fingerprints made by LAD's health function, never IPs.
//
// Sources:
//   health?security=1 (x-cron-secret)  accounts, Supabase Auth audit events, requests LAD
//                                       turned away, row level security, public buckets
//   (the feed also carries wrong-password attempts from Supabase's auth logs and LAD's daily package scan)
//   SUPABASE_URL/auth/v1/settings       whether new sign-ups are allowed
//   SITE_URL response headers           LAD's browser security headers
//   TLS certificates                    days until the website's and Supabase's certificates expire

import { connect } from 'node:tls';
import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';

const ITER = 310000;
const EVENTS_MAX = 200;
const ALERTS_MAX = 60;
const DAY = 864e5;

// ---------- encryption (matches the decrypt in index.html) ----------
export function encrypt(obj, passphrase) {
  const salt = randomBytes(16), iv = randomBytes(12);
  const key = pbkdf2Sync(passphrase, salt, ITER, 32, 'sha256');
  const c = createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([c.update(JSON.stringify(obj), 'utf8'), c.final(), c.getAuthTag()]);
  return { alg: 'AES-GCM', kdf: 'PBKDF2-SHA256', iter: ITER, salt: salt.toString('base64'), iv: iv.toString('base64'), data: data.toString('base64') };
}

export function decrypt(enc, passphrase) {
  const buf = Buffer.from(enc.data, 'base64');
  const key = pbkdf2Sync(passphrase, Buffer.from(enc.salt, 'base64'), enc.iter || ITER, 32, 'sha256');
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(enc.iv, 'base64'));
  d.setAuthTag(buf.subarray(buf.length - 16));
  return JSON.parse(Buffer.concat([d.update(buf.subarray(0, buf.length - 16)), d.final()]).toString('utf8'));
}

// ---------- what Supabase Auth's audit actions mean ----------
// level: info (shown), warn (pushed), critical (urgent push)
export const ACTIONS = {
  login: { label: 'Signed in', level: 'info' },
  logout: { label: 'Signed out', level: 'info' },
  token_revoked: { label: 'Session ended', level: 'info' },
  user_signedup: { label: 'New account created', level: 'critical', why: 'Only you should have an account. If this wasn’t you, delete it in Supabase › Authentication › Users and turn off sign-ups.' },
  user_invited: { label: 'Account invited', level: 'critical', why: 'Someone was invited to LAD.' },
  user_deleted: { label: 'Account deleted', level: 'critical', why: 'An account was deleted.' },
  user_repeated_signup: { label: 'Sign-up tried with an existing email', level: 'warn', why: 'Someone tried to create an account with an email that already has one.' },
  user_recovery_requested: { label: 'Password reset requested', level: 'warn', why: 'If you didn’t ask for a reset, ignore the email and keep an eye on sign-ins.' },
  user_updated_password: { label: 'Password changed', level: 'warn', why: 'If this wasn’t you, reset your password and sign out other sessions.' },
  user_modified: { label: 'Account details changed', level: 'warn', why: 'Email or account details were changed.' },
  user_reauthenticate_requested: { label: 'Re-check of identity asked for', level: 'info' },
  factor_in_progress: { label: 'Two-step setup started', level: 'info' },
  factor_unenrolled: { label: 'Two-step sign-in removed', level: 'critical', why: 'Two-step sign-in was taken off an account. If this wasn’t you, change your password now.' },
  factor_deleted: { label: 'Two-step sign-in removed', level: 'critical', why: 'Two-step sign-in was taken off an account. If this wasn’t you, change your password now.' },
  challenge_created: { label: 'Two-step code asked for', level: 'info' },
  verification_attempted: { label: 'Two-step code entered', level: 'info' },
  mfa_code_login: { label: 'Signed in with two-step', level: 'info' },
  identity_unlinked: { label: 'Sign-in method removed', level: 'warn' },
};
const SIGN_INS = new Set(['login', 'mfa_code_login']);
const label = (a) => ACTIONS[a]?.label || a.replace(/_/g, ' ');

// ---------- posture: things that should always be true ----------
const HEADERS = [
  ['content-security-policy', 'Content-Security-Policy'],
  ['strict-transport-security', 'Strict-Transport-Security'],
  ['x-content-type-options', 'X-Content-Type-Options'],
  ['referrer-policy', 'Referrer-Policy'],
];

// How each check reads when it fails (alert titles).
const BAD = {
  signup: () => 'New sign-ups are open', accounts: () => 'More than one account exists', twostep: () => 'Two-step sign-in is off',
  rls: () => 'A table isn’t locked to its owner', buckets: () => 'File storage is public', setup: () => 'Security logging isn’t set up',
  feed: () => 'Security feed isn’t answering', headers: () => 'Browser security headers are missing',
  deps: () => 'LAD has a high or critical vulnerability', pwlog: () => 'Wrong-password tracking is off',
  tls: (id) => `${id.slice(4)} certificate expires soon`,
};

export function posture(input) {
  const { feed, authSettings, headers, certs } = input;
  const out = [];
  const add = (id, name, ok, severity, detail, fix) => out.push({ id, name, ok, severity, detail, fix: ok ? undefined : fix, bad: BAD[id.replace(/^tls-.*/, 'tls')]?.(id) });

  if (authSettings) {
    const open = authSettings.disable_signup === false;
    add('signup', 'New sign-ups are off', !open, 'critical',
      open ? 'Anyone can create a LAD account and use your paid search and AI features (not your data).' : 'Only existing accounts can sign in.',
      'Supabase › Authentication › Sign In / Providers › turn off “Allow new users to sign up”.');
  } else add('signup', 'New sign-ups are off', null, 'warn', 'Couldn’t read the sign-in settings.', 'Add SUPABASE_PUBLISHABLE_KEY to this repository’s secrets.');

  if (feed && !feed.error) {
    if (feed.accounts) {
      const n = feed.accounts.count;
      add('accounts', 'Only your account exists', n <= 1, 'critical', `${n} ${n === 1 ? 'account' : 'accounts'}${feed.accounts.unconfirmed ? `, ${feed.accounts.unconfirmed} unconfirmed` : ''}.`,
        'Supabase › Authentication › Users: delete any account that isn’t yours.');
      add('twostep', 'Two-step sign-in is on', feed.accounts.withTwoStep >= Math.min(1, n), 'warn',
        feed.accounts.withTwoStep ? 'Your account asks for a code after the password.' : 'A password alone gets into LAD.',
        'Turn on two-step sign-in (an authenticator app) for your LAD account.');
    }
    if (feed.rls) {
      const off = feed.rls.filter((t) => !t.rls).map((t) => t.tbl);
      add('rls', 'Every table is locked to its owner', off.length === 0, 'critical',
        off.length ? `Row level security is off on: ${off.join(', ')}.` : `${feed.rls.length} tables, all with row level security.`,
        'Supabase › Table Editor › the table › turn on RLS (or run its migration again).');
    }
    if (feed.publicBuckets) add('buckets', 'No public file storage', feed.publicBuckets.length === 0, 'warn',
      feed.publicBuckets.length ? `Public: ${feed.publicBuckets.join(', ')}.` : 'Uploaded files need a signed-in link.',
      'Supabase › Storage › the bucket › make it private.');
    if (feed.setupMissing) add('setup', 'Security logging is set up', false, 'warn', feed.setupMissing, feed.setupMissing);
    const fs = feed.failedSignIns;
    add('pwlog', 'Wrong-password tracking is on', Array.isArray(fs) ? true : null, 'warn',
      Array.isArray(fs) ? 'Supabase’s auth logs are read every 15 minutes.' : fs?.error || 'Not set up, so password guessing can’t be spotted.',
      'Supabase › Account › Access Tokens › create a token with only “analytics_logs_read”, then add it as the SUPABASE_ACCESS_TOKEN secret in Edge Functions.');
    const dep = feed.dependencies;
    const depAge = dep ? Math.floor((input.now - new Date(dep.at)) / DAY) : null;
    if (!dep) add('deps', 'No known vulnerabilities in LAD’s packages', null, 'warn', 'No scan has arrived yet.', 'In the LAD repository on GitHub, add the SUPABASE_URL variable and LAD_CRON_SECRET secret, then Actions › Dependency scan › Run workflow.');
    else if (depAge > 3) add('deps', 'No known vulnerabilities in LAD’s packages', null, 'warn', `The last scan was ${depAge} days ago.`, 'Check Actions › Dependency scan in the LAD repository.');
    else {
      const c = dep.counts || {};
      add('deps', 'No known vulnerabilities in LAD’s packages', !c.critical && !c.high, c.critical ? 'critical' : 'warn',
        c.critical || c.high ? `${c.critical || 0} critical and ${c.high || 0} high in ${dep.scanned ?? 'LAD’s'} packages.` : `${dep.scanned ?? 'All'} packages, no high or critical issues${c.moderate ? ` (${c.moderate} moderate)` : ''}.`,
        'See Vulnerabilities below for the update that fixes each one, or merge Dependabot’s pull request.');
    }
  } else add('feed', 'Security feed answering', false, 'warn', feed?.error || 'No answer from the health function.', 'Deploy the health function and check LAD_CRON_SECRET matches CRON_SECRET in Supabase.');

  if (headers) {
    const missing = HEADERS.filter(([k]) => !headers[k]).map(([, n]) => n);
    const framing = headers['x-frame-options'] || /frame-ancestors/i.test(headers['content-security-policy'] || '');
    if (!framing) missing.push('X-Frame-Options');
    add('headers', 'Browser security headers', missing.length === 0, 'warn',
      missing.length ? `Missing: ${missing.join(', ')}.` : 'CSP, HSTS, no-sniff, referrer and framing rules are all sent.',
      'Check vercel.json’s headers section is deployed.');
  }

  for (const c of certs || []) {
    if (c.error) { add(`tls-${c.name}`, `${c.name} certificate`, null, 'warn', c.error, 'Retry later.'); continue; }
    const days = Math.floor((new Date(c.validTo) - input.now) / DAY);
    add(`tls-${c.name}`, `${c.name} certificate is valid`, days >= 14, days < 7 ? 'critical' : 'warn', `${days} days left (renews automatically).`,
      `It should renew on its own. If it gets under a week, check ${c.name === 'Website' ? 'Vercel › Domains' : 'Supabase status'}.`);
  }
  return out;
}

// ---------- what changed since last time ----------
export function analyze(input, prev, now = new Date()) {
  const nowIso = now.toISOString();
  const first = !prev?.updatedAt;
  const networks = { ...(prev?.networks || {}) };
  const sent = new Set(prev?.sent || []);
  const alerts = [...(prev?.alerts || [])];
  const fresh = []; // alerts raised this run
  const raise = (a) => {
    if (sent.has(a.id)) return;
    sent.add(a.id);
    const full = { ...a, at: a.at || nowIso };
    alerts.unshift(full);
    fresh.push(full);
  };

  const feed = input.feed && !input.feed.error ? input.feed : null;
  const lastSeen = prev?.lastEventAt || '';
  const authEvents = (feed?.authEvents || []).slice().sort((a, b) => a.at.localeCompare(b.at));
  const blocked = (feed?.blocked || []).slice().sort((a, b) => a.at.localeCompare(b.at));

  // Sign-in events, oldest first so a network is "new" only the first time.
  const events = [];
  for (const e of authEvents) {
    const isNew = e.at > lastSeen;
    let newNet = false;
    if (e.net && SIGN_INS.has(e.action)) {
      const n = networks[e.net];
      if (!n) { newNet = true; networks[e.net] = { first: e.at, last: e.at, signIns: 1 } }
      else if (isNew) { n.last = e.at > n.last ? e.at : n.last; n.signIns++ }
    }
    const meta = ACTIONS[e.action] || { level: 'info' };
    events.push({ at: e.at, kind: 'auth', action: e.action, label: label(e.action), level: meta.level, net: e.net, newNet });
    if (!isNew || first) continue;
    if (meta.level !== 'info') raise({ id: `auth-${e.action}-${e.at}`, level: meta.level, title: meta.label, detail: meta.why || '', at: e.at, net: e.net });
    if (newNet) raise({ id: `net-${e.net}`, level: 'warn', title: 'Sign-in from a new network', detail: `Network ${e.net} hasn’t signed in before. Fine if you’re somewhere new (another Wi-Fi, mobile data, a VPN). If not, change your password.`, at: e.at, net: e.net });
  }

  // Requests LAD turned away (wrong bot key, wrong cron secret).
  const newBlocked = blocked.filter((b) => b.at > lastSeen);
  for (const b of blocked) events.push({ at: b.at, kind: 'blocked', action: b.source, label: b.event, level: b.severity === 'critical' ? 'critical' : 'warn', net: b.net, newNet: false });
  if (!first && newBlocked.length) {
    const crit = newBlocked.filter((b) => b.severity === 'critical');
    for (const b of crit) raise({ id: `blk-${b.at}-${b.source}`, level: 'critical', title: `Turned away: ${b.event}`, detail: `From ${b.source}, network ${b.net || 'unknown'}.`, at: b.at, net: b.net });
    const rest = newBlocked.filter((b) => b.severity !== 'critical');
    // A wrong key now and then is noise; a burst means someone is trying.
    if (rest.length >= 5) raise({ id: `blk-burst-${rest[rest.length - 1].at}`, level: 'warn', title: `${rest.length} requests turned away`, detail: summarizeBlocked(rest), at: rest[rest.length - 1].at });
  }

  // Wrong passwords: the feed covers 24 hours, so earlier ones are carried over from last time.
  const weekAgoIso = new Date(now - 7 * DAY).toISOString();
  const fails = new Map((prev?.events || []).filter((e) => e.kind === 'failed' && e.at >= weekAgoIso).map((e) => [`${e.at}|${e.net}`, e]));
  const lastFail = prev?.lastFailedAt || '';
  const newFails = [];
  for (const f of Array.isArray(feed?.failedSignIns) ? feed.failedSignIns : []) {
    const k = `${f.at}|${f.net}`;
    if (!fails.has(k)) fails.set(k, { at: f.at, kind: 'failed', action: 'failed', label: 'Wrong password', level: 'warn', net: f.net, newNet: false });
    if (f.at > lastFail) newFails.push(f);
  }
  events.push(...fails.values());
  if (!first && newFails.length >= 5) {
    const strangers = new Set(newFails.filter((f) => f.net && !networks[f.net]).map((f) => f.net)).size;
    const last = newFails.map((f) => f.at).sort().pop();
    raise({ id: `pw-${last}`, level: newFails.length >= 20 ? 'critical' : 'warn', title: newFails.length >= 20 ? 'Many wrong-password attempts' : 'Possible password guessing',
      detail: `${newFails.length} wrong passwords since the last check${strangers ? `, from ${strangers} ${strangers === 1 ? 'network' : 'networks'} that never signed in` : ''}. If it wasn’t you, make sure two-step sign-in is on and your password is long and unique.`, at: last });
  }

  // New high or critical vulnerabilities from LAD's daily package scan.
  const dep = feed?.dependencies;
  for (const it of dep?.items || []) {
    if (!['critical', 'high'].includes(it.severity)) continue;
    if (first) { sent.add(`vuln-${it.id}`); continue }
    raise({ id: `vuln-${it.id}`, level: it.severity === 'critical' ? 'critical' : 'warn', title: `New ${it.severity} vulnerability in ${it.package}`, detail: `${it.cve || it.id}: ${it.title}. Fix: ${it.fix}.${it.dev ? ' Only in a build tool, not the app itself.' : ''}`, at: dep.at });
  }

  // Posture: alert when something that was fine stops being fine.
  const checks = posture({ ...input, now });
  const before = Object.fromEntries((prev?.posture || []).map((p) => [p.id, p.ok]));
  for (const p of checks) {
    if (p.ok === false && before[p.id] !== false) raise({ id: `pos-${p.id}-${nowIso.slice(0, 10)}`, level: p.severity, title: p.bad || p.name, detail: `${p.detail} ${p.fix || ''}`.trim() });
    if (p.ok === true && before[p.id] === false) raise({ id: `pos-${p.id}-ok-${nowIso}`, level: 'info', title: `Fixed: ${(p.bad || p.name).toLowerCase()}`, detail: p.detail });
  }

  // "New" in the timeline marks the first sign-in seen from each network.
  for (const e of events) e.newNet = e.kind === 'auth' && !!e.net && SIGN_INS.has(e.action) && networks[e.net]?.first === e.at;
  events.sort((a, b) => b.at.localeCompare(a.at));
  const weekAgo = new Date(now - 7 * DAY).toISOString();
  const week = events.filter((e) => e.at >= weekAgo);
  const keptAlerts = alerts.filter((a) => a.at >= new Date(now - 30 * DAY).toISOString()).slice(0, ALERTS_MAX);
  const dayAgo = new Date(now - DAY).toISOString();
  const recentBad = keptAlerts.filter((a) => a.at >= dayAgo && a.level !== 'info');
  const level = checks.some((p) => p.ok === false && p.severity === 'critical') || recentBad.some((a) => a.level === 'critical') ? 'alert'
    : checks.some((p) => p.ok === false) || recentBad.length ? 'watch' : 'ok';

  const state = {
    v: 1, updatedAt: nowIso, level,
    kpis: {
      signIns: week.filter((e) => e.kind === 'auth' && SIGN_INS.has(e.action)).length,
      networks: Object.values(networks).filter((n) => n.last >= weekAgo).length,
      newNetworks: Object.values(networks).filter((n) => n.first >= weekAgo).length,
      turnedAway: week.filter((e) => e.kind === 'blocked').length,
      failedSignIns: week.filter((e) => e.kind === 'failed').length,
      vulns: dep?.counts ? { ...dep.counts } : null,
      sessionsRenewed: feed?.refreshes ?? null,
      accounts: feed?.accounts?.count ?? null,
      lastSignIn: feed?.accounts?.lastSignIn ?? null,
    },
    posture: checks,
    alerts: keptAlerts,
    events: events.slice(0, EVENTS_MAX),
    networks,
    dependencies: dep || prev?.dependencies || null,
    lastFailedAt: [lastFail, ...(Array.isArray(feed?.failedSignIns) ? feed.failedSignIns.map((f) => f.at) : [])].sort().pop(),
    lastEventAt: [lastSeen, authEvents.at(-1)?.at || '', blocked.at(-1)?.at || ''].sort().pop(),
    sent: [...sent].slice(-500),
    feedError: input.feed?.error,
  };
  return { state, fresh };
}

function summarizeBlocked(list) {
  const by = {};
  for (const b of list) by[b.event] = (by[b.event] || 0) + 1;
  return Object.entries(by).map(([e, n]) => `${n}× ${e}`).join('; ') + '. If it keeps happening, rotate the key or secret it names.';
}

// ---------- collecting ----------
async function getJson(url, headers, timeout = 15000) {
  try {
    const r = await fetch(url, { headers, signal: AbortSignal.timeout(timeout) });
    const t = await r.text();
    let d; try { d = JSON.parse(t) } catch { return { error: `HTTP ${r.status}, not JSON` } }
    if (!r.ok) return { error: d.error || d.msg || d.message || `HTTP ${r.status}` };
    return d;
  } catch (e) { return { error: e.name === 'TimeoutError' ? 'Timed out' : e.message } }
}

function cert(host, name) {
  return new Promise((resolve) => {
    const s = connect({ host, port: 443, servername: host, timeout: 10000 }, () => {
      const c = s.getPeerCertificate();
      s.end();
      resolve(c?.valid_to ? { name, validTo: new Date(c.valid_to).toISOString() } : { name, error: 'No certificate' });
    });
    s.on('timeout', () => { s.destroy(); resolve({ name, error: 'Timed out' }) });
    s.on('error', (e) => resolve({ name, error: e.message }));
  });
}

async function siteHeaders(siteUrl, bypass) {
  try {
    const r = await fetch(siteUrl, { redirect: 'manual', headers: bypass ? { 'x-vercel-protection-bypass': bypass } : {}, signal: AbortSignal.timeout(15000) });
    // Vercel's sign-in wall answers with its own headers, which say nothing about LAD's.
    if (!r.ok) return null;
    return Object.fromEntries([...r.headers].map(([k, v]) => [k.toLowerCase(), v]));
  } catch { return null }
}

export async function collect({ SB, KEY, CRON_SECRET, SITE_URL, BYPASS }) {
  const host = (u) => { try { return new URL(u).hostname } catch { return '' } };
  const [feed, authSettings, headers, ...certs] = await Promise.all([
    getJson(`${SB}/functions/v1/health?security=1`, { ...(KEY ? { apikey: KEY } : {}), 'x-cron-secret': CRON_SECRET }, 25000),
    KEY ? getJson(`${SB}/auth/v1/settings`, { apikey: KEY }).then((d) => (d.error ? null : d)) : null,
    SITE_URL ? siteHeaders(SITE_URL, BYPASS) : null,
    ...(SITE_URL && host(SITE_URL) ? [cert(host(SITE_URL), 'Website')] : []),
    ...(host(SB) ? [cert(host(SB), 'Supabase')] : []),
  ]);
  return { feed, authSettings, headers, certs };
}

// ---------- the run ----------
export async function runSecurity({ SB, KEY, CRON_SECRET, SITE_URL, BYPASS, PASSPHRASE, notify, file = './security.json', force = false, now = new Date() }) {
  const due = force || now.getUTCMinutes() % 15 < 5;
  if (!due) return;
  if (!SB || !CRON_SECRET) return console.log('Security: skipped (needs SUPABASE_URL and LAD_CRON_SECRET)');
  if (!PASSPHRASE) {
    await writeFile(file, JSON.stringify({ v: 1, updatedAt: now.toISOString(), setup: 'Add a SECURITY_PASSPHRASE secret to the lad-status repository to switch on the Security tab.' }));
    return console.log('Security: skipped (no SECURITY_PASSPHRASE, so nothing can be saved safely)');
  }

  let prev = null;
  try {
    const saved = JSON.parse(await readFile(file, 'utf8'));
    if (saved.enc) prev = decrypt(saved.enc, PASSPHRASE);
  } catch (e) {
    if (e.code !== 'ENOENT') console.warn(`Security: starting fresh (couldn’t read the last results: ${/auth|decrypt/i.test(e.message) ? 'the passphrase changed' : e.message})`);
  }

  const input = await collect({ SB, KEY, CRON_SECRET, SITE_URL, BYPASS });
  const { state, fresh } = analyze(input, prev, now);
  await writeFile(file, JSON.stringify({ v: 1, updatedAt: state.updatedAt, enc: encrypt(state, PASSPHRASE) }));
  console.log(`Security: ${state.level}, ${state.posture.filter((p) => p.ok === false).length} posture problems, ${fresh.length} new alerts${state.feedError ? ` (feed: ${state.feedError})` : ''}`);

  // Pushes say what happened but nothing a stranger could use; details are behind the passphrase.
  const urgent = fresh.filter((a) => a.level === 'critical');
  const watch = fresh.filter((a) => a.level === 'warn');
  if (urgent.length) await notify({ title: urgent.length === 1 ? `LAD security: ${urgent[0].title}` : `LAD security: ${urgent.length} urgent alerts`, message: urgent.map((a) => a.title).join('\n') + '\nOpen the Security tab for details.', priority: 5, tags: ['rotating_light'], tab: 'security' });
  if (watch.length) await notify({ title: watch.length === 1 ? `LAD security: ${watch[0].title}` : `LAD security: ${watch.length} things to check`, message: watch.map((a) => a.title).join('\n'), priority: 4, tags: ['shield'], tab: 'security' });
}
