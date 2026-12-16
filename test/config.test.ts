import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { type TestContext, test } from 'node:test';
import { isAllowed, parseAllowList, resolveConfig } from '../src/config.ts';
import type {
  AuthenticationProvider,
  CredentialStore,
  PeerAdmission,
  PeerScope,
  PluginContext,
  RouteHandler,
  WebAdmission,
  WebRequestHook,
} from '../src/context.ts';
import { apply } from '../src/index.ts';
import { call, fakeCredentials, silentLogger } from './helpers.ts';

const dir = mkdtempSync(join(tmpdir(), 'github-login-'));
const secretFile = join(dir, 'secret');
const emptySecretFile = join(dir, 'empty-secret');
writeFileSync(secretFile, 'file-secret\n');
writeFileSync(emptySecretFile, '   \n');

const base = {
  DSH_GITHUB_AUTH_CLIENT_ID: 'Iv1.test',
  DSH_GITHUB_AUTH_CLIENT_SECRET_FILE: secretFile,
  DSH_GITHUB_AUTH_PUBLIC_URL: 'https://dsh.example',
  DSH_GITHUB_AUTH_ALLOWED_USERS: 'OctoCat, hubot',
};

test('disabled/inert when DSH_GITHUB_AUTH_CLIENT_ID is unset or blank', () => {
  assert.equal(resolveConfig(undefined, {}).kind, 'disabled');
  assert.equal(resolveConfig(undefined, { DSH_GITHUB_AUTH_CLIENT_ID: '  ' }).kind, 'disabled');
});

test('resolves from the environment with defaults', () => {
  const result = resolveConfig(undefined, { ...base });
  assert.equal(result.kind, 'enabled');
  if (result.kind !== 'enabled') return;
  assert.equal(result.config.clientId, 'Iv1.test');
  assert.equal(result.config.clientSecret, 'file-secret');
  assert.equal(result.config.publicUrl, 'https://dsh.example');
  assert.deepEqual([...result.config.allowedUsers.keys()], ['octocat', 'hubot']);
  assert.equal(result.config.sessionDays, 7);
  assert.equal(result.config.webUrl, 'https://github.com');
  assert.equal(result.config.apiUrl, 'https://api.github.com');
});

test('handles inline secret, deletes env secret always, and rejects missing or conflicting secrets', () => {
  const env: Record<string, string | undefined> = {
    ...base,
    DSH_GITHUB_AUTH_CLIENT_SECRET_FILE: undefined,
    DSH_GITHUB_AUTH_CLIENT_SECRET: 'inline-secret',
  };
  const ok = resolveConfig(undefined, env);
  assert.equal(ok.kind, 'enabled');
  assert.equal(ok.kind === 'enabled' && ok.config.clientSecret, 'inline-secret');
  assert.equal('DSH_GITHUB_AUTH_CLIENT_SECRET' in env, false);

  // Deleted even when disabled.
  const disabledEnv: Record<string, string | undefined> = {
    DSH_GITHUB_AUTH_CLIENT_SECRET: 'leftover',
  };
  assert.equal(resolveConfig(undefined, disabledEnv).kind, 'disabled');
  assert.equal('DSH_GITHUB_AUTH_CLIENT_SECRET' in disabledEnv, false);

  // Missing secret fails closed.
  assert.equal(
    resolveConfig(undefined, { ...base, DSH_GITHUB_AUTH_CLIENT_SECRET_FILE: undefined }).kind,
    'invalid',
  );

  // Conflicting secrets (both file and inline non-empty) fail closed.
  const conflictEnv: Record<string, string | undefined> = {
    ...base,
    DSH_GITHUB_AUTH_CLIENT_SECRET: 'also-set',
  };
  const conflict = resolveConfig(undefined, conflictEnv);
  assert.equal(conflict.kind, 'invalid');
  assert.equal('DSH_GITHUB_AUTH_CLIENT_SECRET' in conflictEnv, false);

  // Empty inline secret alongside CLIENT_SECRET_FILE (e.g. Docker Compose default) is allowed.
  const composeEnv: Record<string, string | undefined> = {
    ...base,
    DSH_GITHUB_AUTH_CLIENT_SECRET: '',
  };
  assert.equal(resolveConfig(undefined, composeEnv).kind, 'enabled');
});

test('CLIENT_SECRET_FILE rejects missing or empty files', () => {
  assert.equal(
    resolveConfig(undefined, {
      ...base,
      DSH_GITHUB_AUTH_CLIENT_SECRET_FILE: join(dir, 'does-not-exist'),
    }).kind,
    'invalid',
  );
  assert.equal(
    resolveConfig(undefined, { ...base, DSH_GITHUB_AUTH_CLIENT_SECRET_FILE: emptySecretFile }).kind,
    'invalid',
  );
});

test('publicUrl must be an origin without path, query, fragment, credentials, or trailing slash', () => {
  for (const bad of [
    '',
    'not-a-url',
    'ftp://dsh.example',
    'https://dsh.example/',
    'https://dsh.example/sub',
    'https://dsh.example?a=1',
    'https://dsh.example#frag',
    'https://user:pass@dsh.example',
  ]) {
    assert.equal(
      resolveConfig(undefined, { ...base, DSH_GITHUB_AUTH_PUBLIC_URL: bad }).kind,
      'invalid',
      bad,
    );
  }
  assert.equal(
    resolveConfig(undefined, { ...base, DSH_GITHUB_AUTH_PUBLIC_URL: 'http://127.0.0.1:3080' }).kind,
    'enabled',
  );
});

test('webUrl and apiUrl require https except on loopback hosts', () => {
  for (const field of ['DSH_GITHUB_AUTH_WEB_URL', 'DSH_GITHUB_AUTH_API_URL'] as const) {
    assert.equal(
      resolveConfig(undefined, { ...base, [field]: 'http://github.example' }).kind,
      'invalid',
    );
    assert.equal(
      resolveConfig(undefined, { ...base, [field]: 'http://localhost.evil.com' }).kind,
      'invalid',
    );
    assert.equal(
      resolveConfig(undefined, { ...base, [field]: 'https://github.example?x=1' }).kind,
      'invalid',
    );
    assert.equal(
      resolveConfig(undefined, { ...base, [field]: 'https://github.example#top' }).kind,
      'invalid',
    );
    assert.equal(
      resolveConfig(undefined, { ...base, [field]: 'http://127.0.0.1:8080' }).kind,
      'enabled',
    );
    assert.equal(
      resolveConfig(undefined, { ...base, [field]: 'http://localhost:8080' }).kind,
      'enabled',
    );
    assert.equal(
      resolveConfig(undefined, { ...base, [field]: 'http://[::1]:8080' }).kind,
      'enabled',
    );
    assert.equal(
      resolveConfig(undefined, { ...base, [field]: 'https://ghe.example.com/api/v3/' }).kind,
      'enabled',
    );
  }
});

test('an inline secret still resolves when the plugin is applied again in the same process', () => {
  const env: Record<string, string | undefined> = {
    ...base,
    DSH_GITHUB_AUTH_CLIENT_SECRET_FILE: undefined,
    DSH_GITHUB_AUTH_CLIENT_SECRET: 'inline-secret',
  };
  for (let apply = 0; apply < 3; apply++) {
    const res = resolveConfig(undefined, env);
    assert.equal(res.kind === 'enabled' && res.config.clientSecret, 'inline-secret');
    assert.equal('DSH_GITHUB_AUTH_CLIENT_SECRET' in env, false);
  }
  // A new value set later in the process replaces the remembered one.
  env.DSH_GITHUB_AUTH_CLIENT_SECRET = 'rotated';
  const rotated = resolveConfig(undefined, env);
  assert.equal(rotated.kind === 'enabled' && rotated.config.clientSecret, 'rotated');
  // Another environment does not see it.
  assert.equal(
    resolveConfig(undefined, { ...base, DSH_GITHUB_AUTH_CLIENT_SECRET_FILE: undefined }).kind,
    'invalid',
  );
});

test('fails closed on an empty allowlist and supports comma/whitespace separators', () => {
  assert.equal(
    resolveConfig(undefined, { ...base, DSH_GITHUB_AUTH_ALLOWED_USERS: ' , \t\n ' }).kind,
    'invalid',
  );
  const res = resolveConfig(undefined, {
    ...base,
    DSH_GITHUB_AUTH_ALLOWED_USERS: 'Alice,  Bob\nCHARLIE',
  });
  assert.equal(res.kind, 'enabled');
  if (res.kind === 'enabled') {
    assert.deepEqual([...res.config.allowedUsers.keys()], ['alice', 'bob', 'charlie']);
  }
});

test('allowlist entries may pin a login to a GitHub account id', () => {
  const res = resolveConfig(undefined, {
    ...base,
    DSH_GITHUB_AUTH_ALLOWED_USERS: 'Alice:42, bob',
  });
  assert.equal(res.kind, 'enabled');
  if (res.kind === 'enabled') {
    assert.deepEqual(
      [...res.config.allowedUsers],
      [
        ['alice', 42],
        ['bob', undefined],
      ],
    );
    assert.equal(isAllowed(res.config.allowedUsers, 'ALICE', 42), true);
    assert.equal(isAllowed(res.config.allowedUsers, 'alice', 7), false);
    assert.equal(isAllowed(res.config.allowedUsers, 'bob', 7), true);
    assert.equal(isAllowed(res.config.allowedUsers, 'carol', 42), false);
  }
  for (const bad of ['alice:', 'alice:x', 'alice:0', ':42', 'alice:1:2', 'alice:1,alice:2']) {
    assert.equal(
      resolveConfig(undefined, { ...base, DSH_GITHUB_AUTH_ALLOWED_USERS: bad }).kind,
      'invalid',
      bad,
    );
  }
});

test('DSH_GITHUB_AUTH_SESSION_DAYS accepts whole days from 1 to 365', () => {
  assert.equal(
    resolveConfig(undefined, { ...base, DSH_GITHUB_AUTH_SESSION_DAYS: '1' }).kind,
    'enabled',
  );
  assert.equal(
    resolveConfig(undefined, { ...base, DSH_GITHUB_AUTH_SESSION_DAYS: '365' }).kind,
    'enabled',
  );
  for (const bad of ['0', '366', '1.5', 'x', '-1']) {
    assert.equal(
      resolveConfig(undefined, { ...base, DSH_GITHUB_AUTH_SESSION_DAYS: bad }).kind,
      'invalid',
      bad,
    );
  }
});

function fakeCtx(credentials: CredentialStore = fakeCredentials()) {
  const routes = new Map<string, { auth?: string; handler: RouteHandler }>();
  const providers: AuthenticationProvider[] = [];
  const hooks: WebRequestHook[] = [];
  const peerOptions: unknown[] = [];
  const peers: Array<PeerScope & { abort: () => void }> = [];
  const logger = silentLogger();
  const ctx: PluginContext = {
    connection: {
      createPeer(options: { principal: { kind: 'owner' } }) {
        peerOptions.push(options);
        const controller = new AbortController();
        const peer = {
          signal: controller.signal,
          abort: () => controller.abort(),
          dispose: async () => controller.abort(),
        };
        peers.push(peer);
        return peer;
      },
      authentication: {
        register(provider: AuthenticationProvider) {
          providers.push(provider);
          return async () => {};
        },
        authenticate(request): PeerAdmission {
          for (const provider of providers) {
            const admitted = provider.authenticate(request);
            if (admitted !== undefined) return { peer: admitted };
          }
          return { rejection: 401 };
        },
      },
    },
    credentials,
    logger,
    webServer: {
      register(route) {
        routes.set(route.path, { auth: route.auth, handler: route.handler });
        return () => {
          routes.delete(route.path);
        };
      },
    },
    effect(callback) {
      return callback();
    },
    on(_event, listener) {
      hooks.push(listener);
      return () => {};
    },
    bail(): WebAdmission | undefined {
      return { kind: 'allow' };
    },
  };
  return { ctx, routes, providers, hooks, peerOptions, peers, logger };
}

const configured = () => ({
  clientId: 'Iv1.test',
  clientSecretFile: secretFile,
  publicUrl: 'https://dsh.example',
  allowedUsers: ['octocat'],
});

function captureConsole(t: TestContext) {
  const info: string[] = [];
  const warn: string[] = [];
  const error: string[] = [];
  const fmt = (...args: unknown[]) => args.map(String).join(' ');
  t.mock.method(console, 'log', (...args: unknown[]) => {
    info.push(fmt(...args));
  });
  t.mock.method(console, 'warn', (...args: unknown[]) => {
    warn.push(fmt(...args));
  });
  t.mock.method(console, 'error', (...args: unknown[]) => {
    error.push(fmt(...args));
  });
  return {
    info,
    warn,
    error,
    all: () => [...info, ...warn, ...error].join('\n'),
    reset() {
      info.length = 0;
      warn.length = 0;
      error.length = 0;
    },
  };
}

test('apply registers only /auth/github/status (enabled: false) when not configured', async (t) => {
  const out = captureConsole(t);
  const { ctx, routes, providers, hooks, peerOptions, logger } = fakeCtx();
  const saved = process.env.DSH_GITHUB_AUTH_CLIENT_ID;
  delete process.env.DSH_GITHUB_AUTH_CLIENT_ID;
  try {
    await apply(ctx);
  } finally {
    if (saved !== undefined) process.env.DSH_GITHUB_AUTH_CLIENT_ID = saved;
  }
  assert.deepEqual([...routes.keys()], ['/auth/github/status']);
  assert.equal(providers.length, 0);
  assert.equal(hooks.length, 0);
  assert.equal(peerOptions.length, 0);
  const inertLine = /github-login: inert \(DSH_GITHUB_AUTH_CLIENT_ID is not set\)/u;
  assert.match(out.info.join('\n'), inertLine);
  assert.match(logger.lines.join('\n'), inertLine);
  const statusHandler = routes.get('/auth/github/status')?.handler;
  assert.ok(statusHandler);
  const res = await call(statusHandler, { path: '/auth/github/status' });
  assert.equal(res.status, 200);
  assert.equal(res.headers['x-content-type-options'], 'nosniff');
  assert.deepEqual(JSON.parse(res.body), { enabled: false });
  const headRes = await call(statusHandler, { path: '/auth/github/status', method: 'HEAD' });
  assert.equal(headRes.status, 200);
  assert.equal(headRes.body, '');
  const postRes = await call(statusHandler, { path: '/auth/github/status', method: 'POST' });
  assert.equal(postRes.status, 405);
  assert.equal(postRes.headers.allow, 'GET, HEAD');
});

test('apply fails closed and logs an error when the config is invalid', async (t) => {
  const out = captureConsole(t);
  const { ctx, routes, providers, hooks, logger } = fakeCtx();
  await apply(ctx, { ...configured(), allowedUsers: [] });
  assert.deepEqual([...routes.keys()], ['/auth/github/status']);
  assert.equal(providers.length, 0);
  assert.equal(hooks.length, 0);
  assert.match(out.error.join('\n'), /disabled, configuration is invalid: .*ALLOWED_USERS/u);
  assert.match(logger.lines.join('\n'), /disabled, configuration is invalid: .*ALLOWED_USERS/u);
  assert.doesNotMatch(out.all(), /file-secret/u);
  const res = await call(routes.get('/auth/github/status')!.handler, {
    path: '/auth/github/status',
  });
  assert.deepEqual(JSON.parse(res.body), { enabled: false });
});

test('apply registers anonymous /auth/github/* routes, one owner provider, and the / hook (never exact /)', async (t) => {
  const out = captureConsole(t);
  const credentials = fakeCredentials();
  const { ctx, routes, providers, hooks, peers, peerOptions, logger } = fakeCtx(credentials);
  await apply(ctx, configured());
  assert.match(
    out.info.join('\n'),
    /github-login: enabled \(client id Iv1\.test, publicUrl https:\/\/dsh\.example, 1 allowed user, 1 unpinned\)/u,
  );
  assert.doesNotMatch(out.all(), /file-secret/u);
  assert.doesNotMatch(logger.lines.join('\n'), /file-secret/u);
  assert.deepEqual([...routes.keys()].sort(), [
    '/auth/github/callback',
    '/auth/github/login',
    '/auth/github/logout',
    '/auth/github/status',
  ]);
  for (const route of routes.values()) {
    assert.equal(route.auth, 'anonymous');
  }
  assert.equal(providers.length, 1);
  assert.equal(hooks.length, 1);
  assert.equal(peerOptions.length, 0, 'Peers are created per session, on first use');

  const statusRes = await call(routes.get('/auth/github/status')!.handler, {
    path: '/auth/github/status',
  });
  assert.deepEqual(JSON.parse(statusRes.body), { enabled: true });

  const { BrowserSessions, loadSigningKey } = await import('../src/session.ts');
  const sessions = new BrowserSessions(await loadSigningKey(credentials), {
    publicUrl: 'https://dsh.example',
    sessionDays: 7,
    allowedUsers: parseAllowList(['octocat']),
    now: (() => {
      let t = Date.now() - 60_000; // behind the plugin's clock: no issue time in its future
      return () => t++; // two sessions issued back to back still differ
    })(),
  });
  const cookie = sessions.issue('octocat', 1).split(';')[0] ?? '';
  const authenticate = (headers: Record<string, string>) => providers[0]?.authenticate({ headers });
  const peer = authenticate({ host: 'dsh.example', cookie });
  assert.equal(peer, peers[0]);
  assert.deepEqual(peerOptions, [{ principal: { kind: 'owner' } }]);
  assert.equal(authenticate({ host: 'dsh.example', cookie }), peer, 'one Peer per session');
  assert.equal(authenticate({ host: 'dsh.example' }), undefined);
  assert.equal(authenticate({ host: 'other.example', cookie }), undefined);

  // Another session (another browser) gets its own Peer.
  const other = sessions.issue('octocat', 1).split(';')[0] ?? '';
  assert.notEqual(other, cookie);
  const otherPeer = authenticate({ host: 'dsh.example', cookie: other });
  assert.ok(otherPeer !== undefined && otherPeer !== peer);

  // A Peer dsh disposed is replaced instead of locking the session out.
  peers[0]?.abort();
  const fresh = authenticate({ host: 'dsh.example', cookie });
  assert.ok(fresh !== undefined && fresh !== peer);
  assert.equal(fresh, peers.at(-1));

  // Sign-out disposes that session's Peer and revokes its cookie so replay cannot resurrect a Peer.
  const logout = await call(routes.get('/auth/github/logout')!.handler, {
    path: '/auth/github/logout',
    method: 'POST',
    headers: { host: 'dsh.example', cookie },
  });
  assert.equal(logout.status, 303);
  assert.equal((fresh as PeerScope).signal.aborted, true);
  assert.equal((otherPeer as PeerScope).signal.aborted, false);
  assert.equal(authenticate({ host: 'dsh.example', cookie }), undefined);
  assert.equal(authenticate({ host: 'dsh.example', cookie: other }), otherPeer);
});

test('apply warns when publicUrl uses plain http on a non-loopback host', async (t) => {
  const out = captureConsole(t);
  const lan = fakeCtx(fakeCredentials());
  await apply(lan.ctx, {
    ...configured(),
    publicUrl: 'http://dsh.lan:3080',
    allowedUsers: ['octocat:1'],
  });
  assert.match(lan.logger.lines.join('\n'), /uses plain http:/u);
  assert.match(out.warn.join('\n'), /uses plain http:/u);

  out.reset();
  const local = fakeCtx(fakeCredentials());
  await apply(local.ctx, {
    ...configured(),
    publicUrl: 'http://127.0.0.1:3080',
    allowedUsers: ['octocat:1'],
  });
  assert.doesNotMatch(local.logger.lines.join('\n'), /uses plain http:/u);
  assert.doesNotMatch(out.warn.join('\n'), /uses plain http:/u);
});

test('apply logs pinning summary at startup and warns about unpinned allowlist entries', async (t) => {
  const out = captureConsole(t);
  const pinned = fakeCtx(fakeCredentials());
  await apply(pinned.ctx, {
    ...configured(),
    allowedUsers: ['octocat:1', 'hubot:2', 'monalisa:3'],
  });
  assert.doesNotMatch(pinned.logger.lines.join('\n'), /not pinned/u);
  assert.equal(out.warn.length, 0);
  const allPinnedLine =
    /github-login: enabled \(client id Iv1\.test, publicUrl https:\/\/dsh\.example, 3 allowed users, all pinned\)/u;
  assert.match(out.info.join('\n'), allPinnedLine);
  assert.match(pinned.logger.lines.join('\n'), allPinnedLine);
  assert.doesNotMatch(out.all(), /file-secret/u);

  out.reset();
  const unpinned = fakeCtx(fakeCredentials());
  await apply(unpinned.ctx, { ...configured(), allowedUsers: ['octocat:1', 'hubot'] });
  assert.match(unpinned.logger.lines.join('\n'), /hubot not pinned to a GitHub account id/u);
  assert.match(out.warn.join('\n'), /hubot not pinned to a GitHub account id/u);
  assert.match(
    out.info.join('\n'),
    /github-login: enabled \(client id Iv1\.test, publicUrl https:\/\/dsh\.example, 2 allowed users, 1 unpinned\)/u,
  );

  // Also logs to console when ctx.logger is absent.
  out.reset();
  const noCtxLogger = fakeCtx(fakeCredentials());
  noCtxLogger.ctx.logger = undefined;
  await apply(noCtxLogger.ctx, { ...configured(), allowedUsers: ['octocat:1'] });
  assert.match(
    out.info.join('\n'),
    /github-login: enabled \(client id Iv1\.test, publicUrl https:\/\/dsh\.example, 1 allowed user, all pinned\)/u,
  );
});

test('apply fails closed when the signing key record is corrupt', async (t) => {
  const out = captureConsole(t);
  const { ctx, routes, providers, hooks, logger } = fakeCtx(
    fakeCredentials({ kind: 'grant', payload: { version: 1, secret: 'short' } }),
  );
  await apply(ctx, configured());
  assert.deepEqual([...routes.keys()], ['/auth/github/status']);
  assert.equal(providers.length, 0);
  assert.equal(hooks.length, 0);
  assert.match(out.error.join('\n'), /cannot load the github-login\/browser-session signing key/u);
  assert.match(
    logger.lines.join('\n'),
    /cannot load the github-login\/browser-session signing key/u,
  );
  assert.doesNotMatch(out.info.join('\n'), /github-login: enabled/u);
  const res = await call(routes.get('/auth/github/status')!.handler, {
    path: '/auth/github/status',
  });
  assert.deepEqual(JSON.parse(res.body), { enabled: false });
});
