/**
 * End-to-end check against a real `dsh web` (the dsh on PATH): boots it with
 * this plugin and a loopback mock GitHub OAuth + API server, then walks the
 * browser flow, native fallbacks, host fences, and logout.
 *
 *   npm run build && node e2e/dsh.e2e.ts
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { MockGitHub } from '../test/helpers.ts';

const port = Number(process.env.E2E_PORT ?? 3192);
const listenOrigin = `http://127.0.0.1:${port}`;
const publicHost = 'dsh.test';
const publicUrl = `https://${publicHost}`;
const work = mkdtempSync(join(process.env.TMPDIR ?? tmpdir(), 'github-login-e2e-'));
const home = join(work, 'home');
mkdirSync(home);
writeFileSync(join(work, 'secret'), 'client-secret\n');

const patch = join(work, 'patch.yml');
writeFileSync(
  patch,
  `- insert:\n    - id: github-login\n      name: '${resolve('dist/index.js')}'\n- id: webserver\n  name: '@deepseek-ai/dsh-host-webserver'\n  config:\n    host: '127.0.0.1'\n    port: ${port}\n`,
);

const github = await new MockGitHub().start();
const spawnDsh = (configured = true) => {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    DSH_HOME: home,
    HOME: work,
    DSH_TELEMETRY_DISABLED: '1',
    DSH_GITHUB_AUTH_CLIENT_SECRET_FILE: join(work, 'secret'),
    DSH_GITHUB_AUTH_PUBLIC_URL: publicUrl,
    DSH_GITHUB_AUTH_ALLOWED_USERS: 'OctoCat:1',
    DSH_GITHUB_AUTH_WEB_URL: github.baseUrl,
    DSH_GITHUB_AUTH_API_URL: github.baseUrl,
  };
  if (configured) {
    env.DSH_GITHUB_AUTH_CLIENT_ID = github.clientId;
  } else {
    delete env.DSH_GITHUB_AUTH_CLIENT_ID;
  }
  return spawn(
    'dsh',
    ['web', '--patch', patch, '--no-open', '--port', String(port), '--trusted-host', publicHost],
    {
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
};

let child = spawnDsh();
let output = '';

/** Boot `dsh web` (again, with the same DSH_HOME) and wait until it serves. */
async function boot(): Promise<void> {
  output = '';
  child.stdout.on('data', (d) => {
    output += d;
  });
  child.stderr.on('data', (d) => {
    output += d;
  });
  for (let i = 0; ; i++) {
    if (output.includes('dsh web: http')) break;
    if (child.exitCode !== null || i > 120) throw new Error(`dsh web did not start:\n${output}`);
    await new Promise((r) => setTimeout(r, 500));
  }
}

const nav = { host: publicHost, accept: 'text/html', 'sec-fetch-mode': 'navigate' };
const crossSiteNav = {
  ...nav,
  'sec-fetch-site': 'cross-site',
  'sec-fetch-dest': 'document',
};

interface Reply {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  text: () => Promise<string>;
}

// node:http rather than fetch: lets us set Host and browser Fetch-Metadata headers freely.
const send = (path: string, headers: Record<string, string> = {}, method = 'GET'): Promise<Reply> =>
  new Promise((done, fail) => {
    const req = request(`${listenOrigin}${path}`, { method, headers }, (res) => {
      let body = '';
      res.on('data', (chunk) => {
        body += chunk;
      });
      res.on('end', () =>
        done({ status: res.statusCode ?? 0, headers: res.headers, text: async () => body }),
      );
    });
    req.on('error', fail);
    req.end();
  });

const location = (res: Reply) => String(res.headers.location ?? '');
const pair = (res: Reply, name: string, except?: string) => {
  const raw = res.headers['set-cookie'] ?? [];
  return (Array.isArray(raw) ? raw : [raw])
    .map((c) => c.split(';')[0] ?? '')
    .find((c) => c.startsWith(name) && (except === undefined || !c.startsWith(except)));
};

try {
  await boot();

  // Every plugin activates cleanly with no exact-route collision on "/".
  assert.doesNotMatch(output, /did not activate|duplicate exact route/u);

  // Startup log confirms the plugin is enabled, shows pinning, and never prints the secret.
  assert.match(
    output,
    /github-login: enabled \(client id Iv1\.test, publicUrl https:\/\/dsh\.test, 1 allowed user, all pinned\)/u,
  );
  assert.doesNotMatch(output, /client-secret/u);

  // Status route reports enabled on both publicHost and loopback (for container checks).
  const statusRes = await send('/auth/github/status', { host: publicHost });
  assert.equal(statusRes.status, 200);
  assert.deepEqual(JSON.parse(await statusRes.text()), { enabled: true });
  const loopbackStatus = await send('/auth/github/status', { host: `127.0.0.1:${port}` });
  assert.equal(loopbackStatus.status, 200);
  assert.deepEqual(JSON.parse(await loopbackStatus.text()), { enabled: true });

  // Unauthenticated "/" on publicHost shows 401 with "Login with GitHub" button.
  const signIn = await send('/', nav);
  assert.equal(signIn.status, 401);
  const signInHtml = await signIn.text();
  assert.match(signInHtml, /Login with GitHub/u);
  assert.match(signInHtml, /href="\/auth\/github\/login"/u);
  assert.match(signInHtml, /href="\/\?login=native"/u);
  const signInHead = await send('/', nav, 'HEAD');
  assert.equal(signInHead.status, 401);
  assert.equal(await signInHead.text(), '');

  // Loopback 127.0.0.1 healthcheck returns 401 (dsh's native route).
  const loopback = await send('/', { host: `127.0.0.1:${port}` });
  assert.equal(loopback.status, 401);
  assert.doesNotMatch(await loopback.text(), /Login with GitHub/u);

  // "/?login=native" renders dsh's native pairing/token sign-in page.
  const nativePage = await send('/?login=native', nav);
  assert.equal(nativePage.status, 401);
  assert.match(await nativePage.text(), /dsh-device-pairing/u);

  // Launch-token login still works and its dsh-auth-* cookie unlocks "/" on publicHost.
  const launchUrlText = /dsh web: (\S+)/u.exec(output)?.[1] ?? '';
  const launchUrl = new URL(launchUrlText);
  const viaToken = await send(`/?token=${launchUrl.searchParams.get('token')}`, nav);
  assert.equal(viaToken.status, 303);
  const tokenCookie = pair(viaToken, 'dsh-auth-');
  assert.ok(tokenCookie);
  const viaTokenIndex = await send('/', { ...nav, cookie: tokenCookie });
  assert.equal(viaTokenIndex.status, 200);
  assert.doesNotMatch(await viaTokenIndex.text(), /Login with GitHub/u);

  // Full OAuth + PKCE flow with cross-site callback headers.
  const login = await send('/auth/github/login', nav);
  assert.equal(login.status, 302);
  const state = pair(login, '__Host-dsh-github-state=');
  assert.ok(state, 'state cookie');
  const callback = new URL(github.approve(location(login)));
  const done = await send(`${callback.pathname}${callback.search}`, {
    ...crossSiteNav,
    cookie: state,
  });
  const doneHtml = await done.text();
  assert.equal(done.status, 200, doneHtml);
  assert.equal(location(done), '');
  assert.match(doneHtml, /<meta http-equiv="refresh" content="0;url=\/">/u);
  assert.equal(pair(done, 'dsh-auth-'), undefined, 'launch token is never used');
  assert.equal(github.revoked.length, 1, 'GitHub user access token revoked');
  assert.equal(github.tokens.size, 0);
  const session = pair(done, '__Host-dsh-github-', '__Host-dsh-github-state=');
  assert.ok(session, 'plugin session cookie');

  // Why the callback is a refresh page and not a 303: a redirect would keep GitHub's
  // cross-site navigation going, and dsh's fence refuses a cross-site "/".
  assert.equal((await send('/', { ...crossSiteNav, cookie: session })).status, 403);

  // The real dsh accepts the session cookie on "/" (as the refresh loads it: same-origin),
  // "/api", and owner-gated routes.
  const index = await send('/', {
    ...nav,
    'sec-fetch-site': 'same-origin',
    'sec-fetch-dest': 'document',
    cookie: session,
  });
  assert.equal(index.status, 200);
  const html = await index.text();
  assert.match(html, /<html/iu);
  assert.doesNotMatch(html, /Login with GitHub/u);
  assert.doesNotMatch(html, /dsh-device-pairing/u);

  const api = await send('/api/download.file', { host: publicHost, cookie: session });
  assert.notEqual(api.status, 401, 'dsh /api accepts the cookie');
  assert.equal((await send('/api/download.file', { host: publicHost })).status, 401);

  const owner = await send('/open-in-app/apps', { host: publicHost, cookie: session });
  const ownerBody = await owner.text();
  assert.equal(owner.status, 200, `owner-gated route: ${ownerBody}`);
  assert.ok(Array.isArray(JSON.parse(ownerBody).apps));
  assert.equal((await send('/open-in-app/apps', { host: publicHost })).status, 401);

  // Non-allowlisted GitHub user gets 403 with no session cookie.
  github.login = 'intruder';
  const intruderLogin = await send('/auth/github/login', nav);
  assert.equal(intruderLogin.status, 302);
  const intruderState = pair(intruderLogin, '__Host-dsh-github-state=');
  assert.ok(intruderState);
  const intruderCb = new URL(github.approve(location(intruderLogin)));
  const intruderRes = await send(`${intruderCb.pathname}${intruderCb.search}`, {
    ...crossSiteNav,
    cookie: intruderState,
  });
  assert.equal(intruderRes.status, 403);
  assert.equal(pair(intruderRes, '__Host-dsh-github-', '__Host-dsh-github-state='), undefined);
  github.login = 'octocat';

  // Someone who registered the pinned login under another account id gets 403 too.
  github.id = 2;
  const squatLogin = await send('/auth/github/login', nav);
  const squatState = pair(squatLogin, '__Host-dsh-github-state=');
  assert.ok(squatState);
  const squatCb = new URL(github.approve(location(squatLogin)));
  const squatRes = await send(`${squatCb.pathname}${squatCb.search}`, {
    ...crossSiteNav,
    cookie: squatState,
  });
  assert.equal(squatRes.status, 403);
  assert.equal(pair(squatRes, '__Host-dsh-github-', '__Host-dsh-github-state='), undefined);
  github.id = 1;

  // Undeclared Host gets 403 everywhere.
  assert.equal((await send('/', { host: 'evil.test', accept: 'text/html' })).status, 403);
  assert.equal((await send('/auth/github/login', { host: 'evil.test' })).status, 403);
  assert.equal(
    (
      await send('/auth/github/callback?code=x&state=y', {
        host: 'evil.test',
        'sec-fetch-site': 'cross-site',
        'sec-fetch-mode': 'navigate',
      })
    ).status,
    403,
  );

  // Logout requires POST (GET returns 405), revokes the cookie in memory, clears cookies, and 303s to "/".
  assert.equal((await send('/auth/github/logout', { ...nav, cookie: session })).status, 405);
  assert.equal(
    (
      await send(
        '/auth/github/logout',
        { ...crossSiteNav, origin: 'https://evil.test', cookie: session },
        'POST',
      )
    ).status,
    403,
  );
  const logout = await send(
    '/auth/github/logout',
    {
      ...nav,
      origin: publicUrl,
      'sec-fetch-site': 'same-origin',
      'sec-fetch-dest': 'document',
      cookie: session,
    },
    'POST',
  );
  assert.equal(logout.status, 303);
  assert.equal(location(logout), '/');
  assert.equal(
    pair(logout, '__Host-dsh-github-', '__Host-dsh-github-state='),
    `${session.split('=')[0]}=`,
  );
  // Replaying the logged-out cookie is refused immediately (in-memory revocation).
  assert.equal((await send('/', { ...nav, cookie: session })).status, 401);
  const afterLogout = await send('/', nav);
  assert.equal(afterLogout.status, 401);
  assert.match(await afterLogout.text(), /Login with GitHub/u);

  // Mint a fresh active session before restart, then restart on the same DSH_HOME:
  // the real credential store hands back the existing signing key (modifyRecord declining to write),
  // so earlier active session cookies still verify.
  const login2 = await send('/auth/github/login', nav);
  const state2 = pair(login2, '__Host-dsh-github-state=');
  assert.ok(state2);
  const cb2 = new URL(github.approve(location(login2)));
  const done2 = await send(`${cb2.pathname}${cb2.search}`, { ...crossSiteNav, cookie: state2 });
  assert.equal(done2.status, 200);
  const activeSession = pair(done2, '__Host-dsh-github-', '__Host-dsh-github-state=');
  assert.ok(activeSession);

  child.kill('SIGTERM');
  await new Promise((r) => child.once('exit', r));
  child = spawnDsh();
  await boot();
  const restarted = await send('/auth/github/status', { host: publicHost });
  assert.deepEqual(JSON.parse(await restarted.text()), { enabled: true });
  assert.equal((await send('/', { ...nav, cookie: activeSession })).status, 200);

  // Without DSH_GITHUB_AUTH_CLIENT_ID, startup logs the inert reason and status reports false.
  child.kill('SIGTERM');
  await new Promise((r) => child.once('exit', r));
  child = spawnDsh(false);
  await boot();
  assert.match(output, /github-login: inert \(DSH_GITHUB_AUTH_CLIENT_ID is not set\)/u);
  assert.doesNotMatch(output, /client-secret/u);
  const inertStatus = await send('/auth/github/status', { host: `127.0.0.1:${port}` });
  assert.equal(inertStatus.status, 200);
  assert.deepEqual(JSON.parse(await inertStatus.text()), { enabled: false });

  console.log('e2e: ok');
} catch (error) {
  console.error(output);
  throw error;
} finally {
  child.kill('SIGTERM');
  await github.stop();
}
