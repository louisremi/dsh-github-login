import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { test } from 'node:test';
import { parseAllowList } from '../src/config.ts';
import {
  BrowserSessions,
  CREDENTIAL_KEY,
  loadSigningKey,
  sessionCookieName,
} from '../src/session.ts';
import { fakeCredentials } from './helpers.ts';

const DAY = 86_400_000;
const HOST = 'dsh.example';

async function make(
  options: { now?: () => number; allowed?: string[]; publicUrl?: string; days?: number } = {},
) {
  const credentials = fakeCredentials();
  const key = await loadSigningKey(credentials);
  const sessions = new BrowserSessions(key, {
    publicUrl: options.publicUrl ?? `https://${HOST}`,
    sessionDays: options.days ?? 7,
    allowedUsers: parseAllowList(options.allowed ?? ['octocat']),
    now: options.now,
  });
  return { sessions, key, credentials };
}

const pairOf = (setCookie: string) => setCookie.split(';')[0] ?? '';
const req = (cookie: string, host = HOST) => ({ headers: { host, cookie } });

test('issue and verify round-trip, with __Host- prefix and Lax/HttpOnly/Secure attributes on https', async () => {
  const { sessions } = await make();
  const setCookie = sessions.issue('OctoCat', 1);
  assert.match(setCookie, /^__Host-dsh-github-[A-Za-z0-9_-]+=v1\./u);
  assert.match(setCookie, /; Path=\/; HttpOnly; SameSite=Lax; Secure; Expires=/u);
  assert.match(setCookie, new RegExp(`Max-Age=${7 * 86_400};`, 'u'));
  assert.equal(sessions.verify(req(pairOf(setCookie))), 'octocat');
  assert.equal(sessions.cookieName, sessionCookieName(HOST, true));
});

test('two sessions issued in the same millisecond get distinct cookies and keys (jti)', async () => {
  const fixedNow = 1_700_000_000_000;
  const { sessions } = await make({ now: () => fixedNow });
  const a = pairOf(sessions.issue('octocat', 1));
  const b = pairOf(sessions.issue('octocat', 1));
  assert.notEqual(a, b);
  const sa = sessions.verifySession(req(a));
  const sb = sessions.verifySession(req(b));
  assert.ok(sa && sb);
  assert.notEqual(sa.key, sb.key);
});

test('verify accepts Fetch Headers, case-insensitive records, and rejects array cookie duplicates', async () => {
  const { sessions } = await make();
  const pair = pairOf(sessions.issue('octocat', 1));
  const headers = new Headers({ host: HOST, cookie: `a=1; ${pair}; b=2` });
  assert.equal(sessions.verify({ headers }), 'octocat');
  assert.equal(sessions.verify({ headers: { Host: HOST, Cookie: `a=1; ${pair}` } }), 'octocat');
  assert.equal(sessions.verify({ headers: { host: HOST, cookie: [pair, pair] } }), undefined);
});

test('no Secure attribute or __Host- prefix on an http public URL', async () => {
  const { sessions } = await make({ publicUrl: 'http://dsh.lan:3080' });
  const setCookie = sessions.issue('octocat', 1);
  assert.match(setCookie, /^dsh-github-[A-Za-z0-9_-]+=v1\./u);
  assert.doesNotMatch(setCookie, /__Host-|Secure/u);
  assert.equal(sessions.cookieName, sessionCookieName('dsh.lan:3080', false));
  assert.equal(sessions.verify(req(pairOf(setCookie), 'dsh.lan:3080')), 'octocat');
});

test('tampered payload or signature, non-canonical base64url, malformed values, and duplicates are refused', async () => {
  const { sessions } = await make();
  const pair = pairOf(sessions.issue('octocat', 1));
  const [name, value] = pair.split('=') as [string, string];
  const [v, body, sig] = value.split('.') as [string, string, string];
  const forgedBody = Buffer.from(
    JSON.stringify({ ...JSON.parse(Buffer.from(body, 'base64url').toString()), login: 'hubot' }),
  ).toString('base64url');
  assert.equal(sessions.verify(req(`${name}=${v}.${forgedBody}.${sig}`)), undefined);
  assert.equal(sessions.verify(req(`${name}=${v}.${body}.${sig.slice(0, -2)}AA`)), undefined);
  // Non-canonical base64url variants (padding, ignored chars, mutated trailing bits) must fail.
  assert.equal(sessions.verify(req(`${name}=${v}.${body}.${sig}=`)), undefined);
  assert.equal(sessions.verify(req(`${name}=${v}.${body}.!${sig}`)), undefined);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const lastIdx = alphabet.indexOf(sig.at(-1)!);
  const flippedLast = alphabet[lastIdx ^ 1]!;
  assert.equal(
    sessions.verify(req(`${name}=${v}.${body}.${sig.slice(0, -1)}${flippedLast}`)),
    undefined,
  );
  assert.equal(sessions.verify(req(`${name}=${v}.${body}`)), undefined);
  assert.equal(sessions.verify(req(`${name}=v2.${body}.${sig}`)), undefined);
  assert.equal(sessions.verify(req(`${pair}; ${pair}`)), undefined);
  assert.equal(sessions.verify(req('')), undefined);
});

test('a cookie signed by another key is refused', async () => {
  const a = await make();
  const b = await make();
  assert.equal(b.sessions.verify(req(pairOf(a.sessions.issue('octocat', 1)))), undefined);
});

test('wrong Host is refused (sessions are bound to the public authority)', async () => {
  const { sessions } = await make();
  const pair = pairOf(sessions.issue('octocat', 1));
  assert.equal(sessions.verify(req(pair, 'DSH.example')), 'octocat');
  assert.equal(sessions.verify(req(pair, '10.0.0.5:3080')), undefined);
});

test('expiry, future issue time, and over-long lifetimes are refused', async () => {
  let now = 1_000_000_000_000;
  const { sessions, key } = await make({ now: () => now, days: 1 });
  const pair = pairOf(sessions.issue('octocat', 1));
  now += DAY - 1;
  assert.equal(sessions.verify(req(pair)), 'octocat');
  now += 1;
  assert.equal(sessions.verify(req(pair)), undefined);

  const forge = (payload: object) => {
    const body = `v1.${Buffer.from(JSON.stringify(payload)).toString('base64url')}`;
    return `${sessions.cookieName}=${body}.${createHmac('sha256', key).update(body).digest('base64url')}`;
  };
  const base = { authority: HOST, login: 'octocat', id: 1, jti: 'test-jti' };
  assert.equal(sessions.verify(req(forge({ ...base, iat: now, exp: now + 2 * DAY }))), undefined);
  assert.equal(sessions.verify(req(forge({ ...base, iat: now + 10, exp: now + 100 }))), undefined);
  assert.equal(
    sessions.verify(req(forge({ ...base, id: 0, iat: now, exp: now + 100 }))),
    undefined,
  );
  assert.equal(
    sessions.verify(req(forge({ ...base, jti: '', iat: now, exp: now + 100 }))),
    undefined,
  );
  assert.equal(sessions.verify(req(forge({ ...base, iat: now, exp: now + 100 }))), base.login);
});

test('revoke() rejects replayed session cookies in memory and pruneRevoked() cleans expired entries', async () => {
  let now = 1_000_000_000_000;
  const { sessions } = await make({ now: () => now, days: 1 });
  const a = pairOf(sessions.issue('octocat', 1));
  const b = pairOf(sessions.issue('octocat', 1));
  const sa = sessions.verifySession(req(a));
  assert.ok(sa);
  sessions.revoke(sa.key, sa.exp);
  assert.equal(sessions.verifySession(req(a)), undefined);
  assert.equal(sessions.verify(req(b)), 'octocat');
  now += DAY;
  sessions.pruneRevoked();
  assert.equal(sessions.verifySession(req(a)), undefined);
});

test('removing a user from the allowlist immediately revokes their sessions', async () => {
  const allowed = parseAllowList(['octocat']);
  const credentials = fakeCredentials();
  const sessions = new BrowserSessions(await loadSigningKey(credentials), {
    publicUrl: `https://${HOST}`,
    sessionDays: 7,
    allowedUsers: allowed,
  });
  const pair = pairOf(sessions.issue('octocat', 1));
  assert.equal(sessions.verify(req(pair)), 'octocat');
  // Pinning the login to another account revokes this account's session at once.
  allowed.set('octocat', 2);
  assert.equal(sessions.verify(req(pair)), undefined);
  allowed.set('octocat', 1);
  assert.equal(sessions.verify(req(pair)), 'octocat');
  allowed.delete('octocat');
  assert.equal(sessions.verify(req(pair)), undefined);
});

test('a login pinned to an account id only admits that account, even after a rename', async () => {
  const { sessions } = await make({ allowed: ['alice:42'] });
  assert.equal(sessions.verify(req(pairOf(sessions.issue('alice', 42)))), 'alice');
  // Someone who registered the freed name "alice" has another id.
  assert.equal(sessions.verify(req(pairOf(sessions.issue('alice', 99)))), undefined);
});

test('signing key is created once, reused after restart, and corrupt record fails without overwrite', async () => {
  const credentials = fakeCredentials();
  const first = await loadSigningKey(credentials);
  const second = await loadSigningKey(credentials);
  assert.equal(first.byteLength, 32);
  assert.deepEqual(first, second);
  assert.equal(credentials.records.get(CREDENTIAL_KEY)?.kind, 'grant');

  const corrupt1 = fakeCredentials({ kind: 'secret', payload: 'x' });
  await assert.rejects(loadSigningKey(corrupt1), /unsupported format/u);
  assert.deepEqual(corrupt1.records.get(CREDENTIAL_KEY), { kind: 'secret', payload: 'x' });

  const corrupt2 = fakeCredentials({ kind: 'grant', payload: { version: 1, secret: 'abc' } });
  await assert.rejects(loadSigningKey(corrupt2), /invalid signing key/u);
  assert.deepEqual(corrupt2.records.get(CREDENTIAL_KEY), {
    kind: 'grant',
    payload: { version: 1, secret: 'abc' },
  });

  const nonCanonical = `${first.toString('base64url')}=`;
  const corrupt3 = fakeCredentials({
    kind: 'grant',
    payload: { version: 1, secret: nonCanonical },
  });
  await assert.rejects(loadSigningKey(corrupt3), /invalid signing key/u);
});

test('clear() expires the cookie', async () => {
  const { sessions } = await make();
  assert.match(sessions.clear(), new RegExp(`^${sessions.cookieName}=; Max-Age=0; Path=/`, 'u'));
});
