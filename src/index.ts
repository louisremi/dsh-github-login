import { isLoopbackHost, type RawConfig, resolveConfig } from './config.ts';
import type { Logger, PluginContext } from './context.ts';
import { GitHubOAuthClient } from './github.ts';
import { SessionPeers } from './peers.ts';
import { CALLBACK_PATH, LOGIN_PATH, LOGOUT_PATH, LoginRoutes, STATUS_PATH } from './routes.ts';
import { BrowserSessions, CREDENTIAL_KEY, loadSigningKey } from './session.ts';

export const name = 'github-login';

/** Services needed before the routes and authentication provider can be registered (dsh 0.2.3+). */
export const inject = ['webServer', 'connection', 'connection.authentication', 'credentials'];

/** Interval for disposing expired live Peers and pruning the in-memory logout deny-list. */
const PRUNE_INTERVAL_MS = 60_000;

/**
 * Write operator-facing lines to stdout/stderr (matching `dsh web` itself)
 * while also forwarding to Cordis's `ctx.logger`. In dsh, `ctx.logger` is
 * always defined but only writes to an in-memory buffer by default, so falling
 * back to `console` only when `ctx.logger` is absent hides every log line.
 */
function createLogger(ctxLogger?: Logger): Logger {
  return {
    info: (...args) => {
      console.log(...args);
      ctxLogger?.info(...args);
    },
    warn: (...args) => {
      console.warn(...args);
      ctxLogger?.warn(...args);
    },
    error: (...args) => {
      console.error(...args);
      ctxLogger?.error(...args);
    },
  };
}

/**
 * Sign in to dsh web with a GitHub App (OAuth 2.0 + PKCE) for an allowlisted
 * set of GitHub users, alongside dsh's native launch-token / QR / pairing login.
 * Inert until DSH_GITHUB_AUTH_CLIENT_ID is set.
 */
export async function apply(ctx: PluginContext, raw?: RawConfig): Promise<void> {
  const logger = createLogger(ctx.logger);
  const result = resolveConfig(raw);
  let enabled = false;

  // The browser half asks this before offering its "Sign out" row, so an
  // installed-but-unconfigured plugin adds no UI.
  ctx.effect(
    () =>
      ctx.webServer.register({
        kind: 'exact',
        path: STATUS_PATH,
        auth: 'anonymous',
        handler: (req, res) => {
          if (req.method !== 'GET' && req.method !== 'HEAD') {
            res.writeHead(405, { allow: 'GET, HEAD' }).end();
            return;
          }
          res.writeHead(200, {
            'content-type': 'application/json',
            'cache-control': 'no-store',
            'x-content-type-options': 'nosniff',
          });
          res.end(req.method === 'HEAD' ? undefined : JSON.stringify({ enabled }));
        },
      }),
    `github-login: ${STATUS_PATH}`,
  );

  if (result.kind === 'disabled') {
    logger.info(`github-login: inert (${result.reason}); dsh's own sign-in only`);
    return;
  }
  if (result.kind === 'invalid') {
    // Fail closed: no sign-in route exists, dsh's own sign-in still works.
    logger.error(`github-login: disabled, configuration is invalid: ${result.reason}`);
    return;
  }

  const { config } = result;
  const parsedPublic = new URL(config.publicUrl);
  if (parsedPublic.protocol !== 'https:' && !isLoopbackHost(parsedPublic.hostname)) {
    logger.warn(
      `github-login: DSH_GITHUB_AUTH_PUBLIC_URL (${config.publicUrl}) uses plain http:; ` +
        'session and OAuth state cookies will not carry the Secure attribute or __Host- prefix',
    );
  }
  const unpinned = [...config.allowedUsers].filter(([, id]) => id === undefined);
  if (unpinned.length > 0) {
    // A GitHub login can be renamed and the freed name registered by someone else.
    logger.warn(
      `github-login: ${unpinned.map(([login]) => login).join(', ')} not pinned to a GitHub account id; ` +
        'write login:id in DSH_GITHUB_AUTH_ALLOWED_USERS (each sign-in logs the id) so a renamed login cannot be claimed',
    );
  }

  let key: Buffer;
  try {
    key = await loadSigningKey(ctx.credentials);
  } catch (error) {
    logger.error(
      `github-login: disabled, cannot load the ${CREDENTIAL_KEY} signing key:`,
      error instanceof Error ? error.message : error,
    );
    return;
  }

  const sessions = new BrowserSessions(key, config);
  // dsh disposes these Peers with this plugin's context on unload.
  const peers = new SessionPeers(() => ctx.connection.createPeer({ principal: { kind: 'owner' } }));
  ctx.effect(
    () =>
      ctx.connection.authentication.register({
        authenticate: (request) => {
          const session = sessions.verifySession(request);
          return session === undefined ? undefined : peers.get(session.key, session.exp);
        },
      }),
    'github-login: authentication provider',
  );

  ctx.effect(() => {
    const timer = setInterval(() => {
      peers.prune();
      sessions.pruneRevoked();
    }, PRUNE_INTERVAL_MS);
    timer.unref();
    return () => clearInterval(timer);
  }, 'github-login: session prune timer');

  const github = new GitHubOAuthClient(
    config.webUrl,
    config.apiUrl,
    config.clientId,
    config.clientSecret,
    (message, detail) => logger.warn(message, detail),
  );
  const routes = new LoginRoutes({
    config,
    github,
    sessions,
    signOut: (req) => {
      const session = sessions.verifySession({ headers: req.headers });
      if (session !== undefined) {
        sessions.revoke(session.key, session.exp);
        peers.end(session.key);
      }
    },
    authorize: (request, policy) => ctx.bail(ctx.webServer, 'webserver/authorize', request, policy),
    authenticate: (request) => ctx.connection.authentication.authenticate(request),
    logger,
  });

  const register = (path: string, handler: LoginRoutes['login']) =>
    ctx.effect(
      () => ctx.webServer.register({ kind: 'exact', path, handler, auth: 'anonymous' }),
      `github-login: ${path}`,
    );
  register(LOGIN_PATH, routes.login);
  register(CALLBACK_PATH, routes.callback);
  register(LOGOUT_PATH, routes.logout);

  ctx.effect(() => ctx.on('webserver/request', routes.requestHook), 'github-login: / hook');

  enabled = true;
  const total = config.allowedUsers.size;
  const pinSummary = unpinned.length === 0 ? 'all pinned' : `${unpinned.length} unpinned`;
  logger.info(
    `github-login: enabled (client id ${config.clientId}, publicUrl ${config.publicUrl}, ` +
      `${total} allowed user${total === 1 ? '' : 's'}, ${pinSummary})`,
  );
}
