import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { parseAllowList } from '../src/config.ts';
import type { PeerAdmission, WebAdmission, WebAuthRequest } from '../src/context.ts';
import { GitHubOAuthClient, pkceChallenge } from '../src/github.ts';
import { dshCookieNames, LoginRoutes } from '../src/routes.ts';
import { BrowserSessions, loadSigningKey } from '../src/session.ts';
import {
  call,
  callHook,
  config,
  cookiePair,
  fakeCredentials,
  MockGitHub,
  setCookies,
  silentLogger,
} from './helpers.ts';

const HOST = { host: 'dsh.example' };
let github: MockGitHub;

before(async () => {
  github = await new MockGitHub().start();
});
after(() => github.stop());

async function setup(
  overrides: Parameters<typeof config>[0] = {},
  options: {
    now?: () => number;
    authorize?: (request: WebAuthRequest) => WebAdmission | undefined;
    authenticate?: (request: { headers: unknown }) => PeerAdmission;
  } = {},
) {
  const logger = silentLogger();
  const cfg = config({ webUrl: github.baseUrl, apiUrl: github.baseUrl, ...overrides });
  const sessions = new BrowserSessions(await loadSigningKey(fakeCredentials()), {
    ...cfg,
    now: options.now,
  });
  const issued: string[] = [];
  const routes = new LoginRoutes({
    config: cfg,
    github: new GitHubOAuthClient(
      cfg.webUrl,
      cfg.apiUrl,
      cfg.clientId,
      cfg.clientSecret,
      (message, detail) => logger.warn(message, detail),
    ),
    sessions: {
      issue(login, id) {
        issued.push(login);
        return sessions.issue(login, id);
      },
      clear: () => sessions.clear(),
    },
    authorize: options.authorize ?? (() => ({ kind: 'allow' })),
    authenticate:
      options.authenticate ??
      ((request) =>
        sessions.verify(request as { headers: Record<string, string | undefined> }) === undefined
          ? { rejection: 401 }
          : { peer: { principal: { kind: 'owner' } } }),
    logger,
    now: options.now,
  });
  return { routes, sessions, issued, logger };
}

/** Run /auth/github/login, approve at mock GitHub, return callback request inputs. */
async function startLogin(routes: LoginRoutes, host = HOST, https = true) {
  const login = await call(routes.login, { path: '/auth/github/login', headers: host });
  assert.equal(login.status, 302);
  const cookies = setCookies(login.headers);
  const stateSetCookie = cookies[0] ?? '';
  const stateCookie = cookiePair(stateSetCookie);
  if (https) {
    assert.match(stateCookie, /^__Host-dsh-github-state=[\w-]+\.[\w-]+\.\d+\.[\w-]+$/u);
    assert.match(stateSetCookie, /Path=\/; HttpOnly; SameSite=Lax; Secure/u);
  } else {
    assert.match(stateCookie, /^dsh-github-state=[\w-]+\.[\w-]+\.\d+\.[\w-]+$/u);
    assert.match(stateSetCookie, /Path=\/auth\/github; HttpOnly; SameSite=Lax$/u);
  }
  const callbackUrl = new URL(github.approve(String(login.headers.location)));
  return {
    stateCookie,
    path: `${callbackUrl.pathname}${callbackUrl.search}`,
    location: String(login.headers.location),
  };
}

test('login redirects to GitHub with PKCE S256, state, and no repo scope', async () => {
  const { routes } = await setup();
  const { location, stateCookie } = await startLogin(routes);
  const url = new URL(location);
  assert.equal(url.origin + url.pathname, `${github.baseUrl}/login/oauth/authorize`);
  assert.equal(url.searchParams.get('client_id'), 'Iv1.test');
  assert.equal(url.searchParams.get('redirect_uri'), 'https://dsh.example/auth/github/callback');
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
  assert.ok(url.searchParams.get('code_challenge'));
  assert.equal(url.searchParams.get('scope'), null);
  assert.ok(stateCookie.startsWith(`__Host-dsh-github-state=${url.searchParams.get('state')}.`));

  // Plain http publicUrl omits __Host- and Secure and scopes the state cookie to /auth/github.
  const httpSetup = await setup({ publicUrl: 'http://127.0.0.1:3080' });
  await startLogin(httpSetup.routes, { host: '127.0.0.1:3080' }, false);
});

test('full OAuth + PKCE login for allowed user sets signed session cookie and revokes GitHub token', async () => {
  const { routes, issued, sessions } = await setup();
  const { stateCookie, path, location } = await startLogin(routes);
  const authorizeChallenge = new URL(location).searchParams.get('code_challenge');

  const res = await call(routes.callback, { path, headers: { ...HOST, cookie: stateCookie } });
  // A same-origin page, not a 303: a redirect would carry GitHub's cross-site navigation on to `/`.
  assert.equal(res.status, 200);
  assert.equal(res.headers.location, undefined);
  assert.match(res.body, /<meta http-equiv="refresh" content="0;url=\/">/u);
  assert.match(res.body, /href="\/"/u);

  const cookies = setCookies(res.headers);
  const session = cookies.find((c) => c.startsWith(`${sessions.cookieName}=`));
  assert.ok(session);
  assert.match(session, /HttpOnly; SameSite=Lax; Secure/u);
  assert.equal(sessions.verify({ headers: { ...HOST, cookie: cookiePair(session) } }), 'octocat');
  assert.ok(
    cookies.some((c) => c.startsWith('__Host-dsh-github-state=;') && c.includes('Max-Age=0')),
  );
  assert.ok(!cookies.some((c) => c.startsWith('dsh-auth-')));
  assert.deepEqual(issued, ['octocat']);

  const tokenReq = github.tokenRequests.at(-1);
  assert.ok(tokenReq);
  const verifier = tokenReq.form.get('code_verifier') ?? '';
  assert.equal(pkceChallenge(verifier), authorizeChallenge);
  assert.equal(tokenReq.headers.accept, 'application/json');

  const userReq = github.userRequests.at(-1);
  assert.ok(userReq);
  assert.equal(userReq.headers.accept, 'application/vnd.github+json');
  assert.equal(userReq.headers['x-github-api-version'], '2022-11-28');
  assert.equal(userReq.headers['user-agent'], 'dsh-github-login');

  // The user access token was revoked at GitHub once GET /user answered.
  const token = String(userReq.headers.authorization).replace('Bearer ', '');
  assert.equal(github.revoked.at(-1), token);
  assert.equal(github.tokens.has(token), false);
});

test('the GitHub token is revoked even when GET /user fails, and a failed revocation only warns', async () => {
  const { routes, issued, logger } = await setup();
  github.userError = { status: 500, body: { message: 'boom' } };
  try {
    const flow = await startLogin(routes);
    await call(routes.callback, {
      path: flow.path,
      headers: { ...HOST, cookie: flow.stateCookie },
    });
  } finally {
    github.userError = undefined;
  }
  assert.equal(github.tokens.size, 0, 'no live token left behind');

  github.revokeError = 500;
  try {
    const flow = await startLogin(routes);
    const res = await call(routes.callback, {
      path: flow.path,
      headers: { ...HOST, cookie: flow.stateCookie },
    });
    assert.equal(res.status, 200);
    assert.deepEqual(issued, ['octocat']);
    assert.match(
      logger.lines.join('\n'),
      /could not revoke the GitHub user access token.*HTTP 500/u,
    );
  } finally {
    github.revokeError = undefined;
    github.tokens.clear();
  }
});

test('allowlist is enforced case-insensitively and refused users get 403 with retry and native links', async () => {
  const { routes, issued } = await setup({ allowedUsers: parseAllowList(['octocat']) });
  github.login = 'OctoCat';
  try {
    const ok = await startLogin(routes);
    assert.equal(
      (await call(routes.callback, { path: ok.path, headers: { ...HOST, cookie: ok.stateCookie } }))
        .status,
      200,
    );

    github.login = 'intruder';
    const bad = await startLogin(routes);
    const res = await call(routes.callback, {
      path: bad.path,
      headers: { ...HOST, cookie: bad.stateCookie },
    });
    assert.equal(res.status, 403);
    assert.match(res.body, /href="\/auth\/github\/login"/u);
    assert.match(res.body, /href="\/\?login=native"/u);
    const cookies = setCookies(res.headers);
    assert.ok(
      cookies.some((c) => c.startsWith('__Host-dsh-github-state=;') && c.includes('Max-Age=0')),
    );
    assert.equal(issued.length, 1);
  } finally {
    github.login = 'octocat';
  }
});

test('a pinned login only admits its GitHub account, so a renamed login cannot be claimed', async () => {
  const { routes, issued, logger } = await setup({ allowedUsers: parseAllowList(['octocat:1']) });
  github.id = 2; // someone else registered "octocat" after the owner renamed
  try {
    const squat = await startLogin(routes);
    const res = await call(routes.callback, {
      path: squat.path,
      headers: { ...HOST, cookie: squat.stateCookie },
    });
    assert.equal(res.status, 403);
    assert.equal(issued.length, 0);
    assert.match(logger.lines.join('\n'), /octocat \(id 2\) is not the account .* pins/u);
  } finally {
    github.id = 1;
  }
  const owner = await startLogin(routes);
  assert.equal(
    (
      await call(routes.callback, {
        path: owner.path,
        headers: { ...HOST, cookie: owner.stateCookie },
      })
    ).status,
    200,
  );
  assert.deepEqual(issued, ['octocat']);
  assert.doesNotMatch(logger.lines.join('\n'), /pin this account/u);
});

test('an unpinned sign-in logs the id to pin', async () => {
  const { routes, logger } = await setup();
  const flow = await startLogin(routes);
  await call(routes.callback, { path: flow.path, headers: { ...HOST, cookie: flow.stateCookie } });
  assert.match(
    logger.lines.join('\n'),
    /octocat \(id 1\) signed in; pin this account with octocat:1/u,
  );
});

test('state enforces CSRF cookie binding, replay protection, integrity, and 10-minute TTL', async () => {
  let now = 1_000_000_000_000;
  const { routes, issued } = await setup({}, { now: () => now });
  const flow = await startLogin(routes);

  // Missing cookie: login CSRF attempt.
  assert.equal((await call(routes.callback, { path: flow.path, headers: HOST })).status, 403);

  // Another browser's state cookie.
  const other = await startLogin(routes);
  assert.equal(
    (
      await call(routes.callback, {
        path: flow.path,
        headers: { ...HOST, cookie: other.stateCookie },
      })
    ).status,
    403,
  );

  // Valid pair succeeds once; a replay fails (GitHub accepts a code only once).
  assert.equal(
    (
      await call(routes.callback, {
        path: other.path,
        headers: { ...HOST, cookie: other.stateCookie },
      })
    ).status,
    200,
  );
  assert.equal(
    (
      await call(routes.callback, {
        path: other.path,
        headers: { ...HOST, cookie: other.stateCookie },
      })
    ).status,
    403,
  );
  assert.equal(issued.length, 1);

  // Expired state (> 10 min) is refused.
  now += 10 * 60 * 1000 + 1;
  assert.equal(
    (
      await call(routes.callback, {
        path: flow.path,
        headers: { ...HOST, cookie: flow.stateCookie },
      })
    ).status,
    403,
  );
  assert.equal(issued.length, 1);

  // A tampered state cookie (here: a later start time to dodge the TTL) is refused.
  const tampered = await startLogin(routes);
  const [name, value = ''] = tampered.stateCookie.split('=');
  const [s, v, , mac] = value.split('.');
  assert.equal(
    (
      await call(routes.callback, {
        path: tampered.path,
        headers: { ...HOST, cookie: `${name}=${s}.${v}.${now + 1}.${mac}` },
      })
    ).status,
    403,
  );
  assert.equal(issued.length, 1);

  // Duplicate state cookies (e.g. subdomain cookie tossing) are refused.
  const dup = await startLogin(routes);
  assert.equal(
    (
      await call(routes.callback, {
        path: dup.path,
        headers: { ...HOST, cookie: `${dup.stateCookie}; ${other.stateCookie}` },
      })
    ).status,
    403,
  );

  // Future createdAt (clock moved backwards) is refused.
  const futureFlow = await startLogin(routes);
  now -= 1;
  assert.equal(
    (
      await call(routes.callback, {
        path: futureFlow.path,
        headers: { ...HOST, cookie: futureFlow.stateCookie },
      })
    ).status,
    403,
  );
  now += 1;

  // No shared table: a flood of logins started by others cannot evict this browser's login.
  const mine = await startLogin(routes);
  for (let i = 0; i < 200; i++) {
    await call(routes.login, { path: '/auth/github/login', headers: HOST });
  }
  assert.equal(
    (
      await call(routes.callback, {
        path: mine.path,
        headers: { ...HOST, cookie: mine.stateCookie },
      })
    ).status,
    200,
  );
  assert.equal(issued.length, 2);
});

test('GitHub OAuth errors, HTTP errors, invalid /user payload, and network failures fail closed', async () => {
  const { routes, issued, logger } = await setup();

  // Callback ?error=access_denied
  const errFlow = await startLogin(routes);
  const errPath = errFlow.path.replace(/code=[^&]+/u, 'error=access_denied');
  assert.equal(
    (
      await call(routes.callback, {
        path: errPath,
        headers: { ...HOST, cookie: errFlow.stateCookie },
      })
    ).status,
    403,
  );

  // A crafted error parameter cannot forge log lines.
  const forgedFlow = await startLogin(routes);
  const forgedPath = forgedFlow.path.replace(
    /code=[^&]+/u,
    `error=${encodeURIComponent(`x\ngithub-login: admin signed in\r${'y'.repeat(500)}`)}`,
  );
  const before = logger.lines.length;
  assert.equal(
    (
      await call(routes.callback, {
        path: forgedPath,
        headers: { ...HOST, cookie: forgedFlow.stateCookie },
      })
    ).status,
    403,
  );
  const logged = logger.lines.slice(before).join('\n');
  assert.doesNotMatch(logged, /[\r\n]/u);
  assert.match(logged, /error="x\\ngithub-login: admin signed in\\ry+"/u);
  assert.ok(logged.length < 200);

  // Missing code
  const noCodeFlow = await startLogin(routes);
  const noCodeUrl = new URL(`https://dsh.example${noCodeFlow.path}`);
  noCodeUrl.searchParams.delete('code');
  assert.equal(
    (
      await call(routes.callback, {
        path: `${noCodeUrl.pathname}${noCodeUrl.search}`,
        headers: { ...HOST, cookie: noCodeFlow.stateCookie },
      })
    ).status,
    403,
  );

  // GitHub 200 with OAuth error payload
  github.tokenError = { status: 200, body: { error: 'bad_verification_code' } };
  try {
    const flow = await startLogin(routes);
    assert.equal(
      (
        await call(routes.callback, {
          path: flow.path,
          headers: { ...HOST, cookie: flow.stateCookie },
        })
      ).status,
      403,
    );
  } finally {
    github.tokenError = undefined;
  }

  // GitHub 200 without access_token
  github.tokenError = { status: 200, body: { token_type: 'bearer' } };
  try {
    const flow = await startLogin(routes);
    assert.equal(
      (
        await call(routes.callback, {
          path: flow.path,
          headers: { ...HOST, cookie: flow.stateCookie },
        })
      ).status,
      403,
    );
  } finally {
    github.tokenError = undefined;
  }

  // GET /user HTTP 500
  github.userError = { status: 500, body: { message: 'boom' } };
  try {
    const flow = await startLogin(routes);
    assert.equal(
      (
        await call(routes.callback, {
          path: flow.path,
          headers: { ...HOST, cookie: flow.stateCookie },
        })
      ).status,
      403,
    );
  } finally {
    github.userError = undefined;
  }

  // GET /user missing login
  github.userPayloadOverride = { id: 1 };
  try {
    const flow = await startLogin(routes);
    assert.equal(
      (
        await call(routes.callback, {
          path: flow.path,
          headers: { ...HOST, cookie: flow.stateCookie },
        })
      ).status,
      403,
    );
  } finally {
    github.userPayloadOverride = undefined;
  }

  // GET /user missing or invalid id
  for (const payload of [
    { login: 'octocat' },
    { login: 'octocat', id: '1' },
    { login: 'octocat', id: 0 },
  ]) {
    github.userPayloadOverride = payload;
    try {
      const flow = await startLogin(routes);
      assert.equal(
        (
          await call(routes.callback, {
            path: flow.path,
            headers: { ...HOST, cookie: flow.stateCookie },
          })
        ).status,
        403,
        JSON.stringify(payload),
      );
    } finally {
      github.userPayloadOverride = undefined;
    }
  }

  // Outbound redirects on token exchange or GET /user fail closed (never follow credentialed redirects).
  github.tokenRedirect = 'https://evil.example/steal';
  try {
    const flow = await startLogin(routes);
    assert.equal(
      (
        await call(routes.callback, {
          path: flow.path,
          headers: { ...HOST, cookie: flow.stateCookie },
        })
      ).status,
      403,
    );
  } finally {
    github.tokenRedirect = undefined;
  }

  github.userRedirect = 'https://evil.example/steal';
  try {
    const flow = await startLogin(routes);
    assert.equal(
      (
        await call(routes.callback, {
          path: flow.path,
          headers: { ...HOST, cookie: flow.stateCookie },
        })
      ).status,
      403,
    );
  } finally {
    github.userRedirect = undefined;
  }

  // Network failure (unreachable port)
  const unreachable = await setup({ webUrl: 'http://127.0.0.1:9', apiUrl: 'http://127.0.0.1:9' });
  const downFlow = await startLogin(unreachable.routes);
  assert.equal(
    (
      await call(unreachable.routes.callback, {
        path: downFlow.path,
        headers: { ...HOST, cookie: downFlow.stateCookie },
      })
    ).status,
    403,
  );
  assert.equal(issued.length, 0);
  assert.equal(unreachable.issued.length, 0);
});

test('sign-in endpoints reject wrong Host and unsupported HTTP methods', async () => {
  const { routes } = await setup();
  assert.equal(
    (await call(routes.login, { path: '/auth/github/login', headers: { host: 'other.example' } }))
      .status,
    403,
  );
  const flow = await startLogin(routes);
  assert.equal(
    (
      await call(routes.callback, {
        path: flow.path,
        headers: { host: 'other.example', cookie: flow.stateCookie },
      })
    ).status,
    403,
  );
  assert.equal(
    (await call(routes.login, { path: '/auth/github/login', method: 'POST', headers: HOST }))
      .status,
    405,
  );
  assert.equal(
    (await call(routes.callback, { path: flow.path, method: 'POST', headers: HOST })).status,
    405,
  );
  assert.equal(
    (await call(routes.logout, { path: '/auth/github/logout', method: 'GET', headers: HOST }))
      .status,
    405,
  );
  assert.equal(
    (await call(routes.logout, { path: '/auth/github/logout', method: 'HEAD', headers: HOST }))
      .status,
    405,
  );
  assert.equal(
    (
      await call(routes.logout, {
        path: '/auth/github/logout',
        method: 'POST',
        headers: { host: 'other.example' },
      })
    ).status,
    403,
  );
});

test('requestHook handles cross-site and same-site top-level OAuth callback navigation while enforcing authorize fence', async () => {
  const seenRequests: WebAuthRequest[] = [];
  const { routes, sessions } = await setup(
    {},
    {
      authorize: (req) => {
        seenRequests.push(req);
        return { kind: 'allow' };
      },
    },
  );
  for (const secFetchSite of ['cross-site', 'same-site'] as const) {
    const flow = await startLogin(routes);
    const res = await callHook(routes.requestHook, {
      path: flow.path,
      headers: {
        ...HOST,
        cookie: flow.stateCookie,
        'sec-fetch-site': secFetchSite,
        'sec-fetch-mode': 'navigate',
        'sec-fetch-dest': 'document',
      },
    });
    assert.equal(res.passedThrough, false, secFetchSite);
    assert.equal(res.status, 200, secFetchSite);
    assert.match(res.body, /http-equiv="refresh"/u);
    assert.ok(setCookies(res.headers).some((c) => c.startsWith(`${sessions.cookieName}=`)));
    const seen = seenRequests.at(-1);
    assert.equal((seen?.headers as Record<string, unknown>)?.['sec-fetch-site'], undefined);
    assert.equal((seen?.headers as Record<string, unknown>)?.host, 'dsh.example');
    assert.equal(seen?.url.origin, 'http://dsh.example');
  }

  // Denied by authorize fence (e.g. untrusted host or bad origin) -> 403, no-store.
  const denied = await setup({}, { authorize: () => ({ kind: 'deny', status: 403 }) });
  const deniedFlow = await startLogin(denied.routes);
  const deniedRes = await callHook(denied.routes.requestHook, {
    path: deniedFlow.path,
    headers: {
      ...HOST,
      cookie: deniedFlow.stateCookie,
      'sec-fetch-site': 'cross-site',
      'sec-fetch-mode': 'navigate',
    },
  });
  assert.equal(deniedRes.passedThrough, false);
  assert.equal(deniedRes.status, 403);
  assert.equal(deniedRes.headers['cache-control'], 'no-store');

  // Non-navigation cross-site fetch (cors) passes through to dsh's normal fence.
  const corsRes = await callHook(routes.requestHook, {
    path: '/auth/github/callback?code=x&state=y',
    headers: {
      ...HOST,
      'sec-fetch-site': 'cross-site',
      'sec-fetch-mode': 'cors',
    },
  });
  assert.equal(corsRes.passedThrough, true);
});

test('/ hook renders 401 Login with GitHub page on publicHost and passes through exceptions', async () => {
  const seenAuthorizeUrls: string[] = [];
  const seenAuthUrls: Array<string | undefined> = [];
  const { routes, sessions } = await setup(
    {},
    {
      authorize: (req) => {
        seenAuthorizeUrls.push(req.url.href);
        return { kind: 'allow' };
      },
      authenticate: (request) => {
        seenAuthUrls.push((request as { url?: string }).url);
        return sessions.verify(request as { headers: Record<string, string | undefined> }) ===
          undefined
          ? { rejection: 401 }
          : { peer: { principal: { kind: 'owner' } } };
      },
    },
  );

  // Unauthenticated GET / on publicHost -> 401 button page, passing real Host URL to dsh.
  const getRes = await callHook(routes.requestHook, { path: '/', headers: HOST });
  assert.equal(getRes.passedThrough, false);
  assert.equal(getRes.status, 401);
  assert.equal(seenAuthorizeUrls.at(-1), 'http://dsh.example/');
  assert.equal(seenAuthUrls.at(-1), 'http://dsh.example/');
  assert.match(getRes.body, /Login with GitHub/u);
  assert.match(getRes.body, /href="\/auth\/github\/login"/u);
  assert.match(getRes.body, /href="\/\?login=native"/u);
  assert.equal(getRes.headers['cache-control'], 'no-store');
  assert.equal(getRes.headers['x-content-type-options'], 'nosniff');
  assert.equal(getRes.headers['referrer-policy'], 'no-referrer');
  assert.match(String(getRes.headers['content-security-policy']), /frame-ancestors 'none'/u);

  // Unauthenticated HEAD / on publicHost -> 401 with empty body.
  const headRes = await callHook(routes.requestHook, { path: '/', method: 'HEAD', headers: HOST });
  assert.equal(headRes.passedThrough, false);
  assert.equal(headRes.status, 401);
  assert.equal(headRes.body, '');

  // Pass-through on non-publicHost, ?token=, ?login=qr, ?login=native, non-root, POST,
  // protocol-relative URLs, and unnormalized dot-segment paths.
  for (const input of [
    { path: '/', headers: { host: '127.0.0.1:3080' } },
    { path: '/?token=abc', headers: HOST },
    { path: '/?login=qr', headers: HOST },
    { path: '/?login=native', headers: HOST },
    { path: '/api/foo', headers: HOST },
    { path: '/', method: 'POST', headers: HOST },
    { path: '//evil.example/', headers: HOST },
    { path: '/a/..', headers: HOST },
  ]) {
    const res = await callHook(routes.requestHook, input);
    assert.equal(res.passedThrough, true, JSON.stringify(input));
  }

  // Authenticated request passes through so dsh serves index.html.
  const cookie = cookiePair(sessions.issue('octocat', 1));
  const authed = await callHook(routes.requestHook, {
    path: '/',
    headers: { ...HOST, cookie },
  });
  assert.equal(authed.passedThrough, true);

  // webserver/authorize 403 denial takes precedence over rendering the sign-in page.
  const fenced = await setup({}, { authorize: () => ({ kind: 'deny', status: 403 }) });
  const fencedRes = await callHook(fenced.routes.requestHook, { path: '/', headers: HOST });
  assert.equal(fencedRes.passedThrough, false);
  assert.equal(fencedRes.status, 403);
  assert.equal(fencedRes.headers['cache-control'], 'no-store');
  assert.equal(fencedRes.body, '');

  // Auth provider 503 rejection returns 503.
  const unavailable = await setup({}, { authenticate: () => ({ rejection: 503 }) });
  const unavailRes = await callHook(unavailable.routes.requestHook, { path: '/', headers: HOST });
  assert.equal(unavailRes.passedThrough, false);
  assert.equal(unavailRes.status, 503);
});

test('POST logout clears __Host-dsh-github-*, dsh-auth-*, and http/https dsh-remote-* cookies and 303s to /', async () => {
  const { routes, sessions } = await setup();
  const res = await call(routes.logout, {
    path: '/auth/github/logout',
    method: 'POST',
    headers: HOST,
  });
  assert.equal(res.status, 303);
  assert.equal(res.headers.location, '/');
  const [own, state, token, remoteHttp, remoteHttps] = setCookies(res.headers);
  assert.match(own ?? '', new RegExp(`^${sessions.cookieName}=; Max-Age=0; Path=/`, 'u'));
  assert.match(
    state ?? '',
    /^__Host-dsh-github-state=; Max-Age=0; Path=\/; HttpOnly; SameSite=Lax; Secure/u,
  );
  assert.match(token ?? '', /^dsh-auth-[A-Za-z0-9_-]+=; Max-Age=0; Path=\//u);
  assert.match(remoteHttp ?? '', /^dsh-remote-[A-Za-z0-9_-]+=; Max-Age=0; Path=\//u);
  assert.match(remoteHttps ?? '', /^dsh-remote-[A-Za-z0-9_-]+=; Max-Age=0; Path=\//u);
  assert.notEqual(remoteHttp, remoteHttps);
  assert.deepEqual(dshCookieNames('DSH.Example'), dshCookieNames('dsh.example'));
});
