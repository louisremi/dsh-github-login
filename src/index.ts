import { type RawConfig, resolveConfig } from './config.ts';
import type { Logger, PluginContext } from './context.ts';
import { GitHubOAuthClient } from './github.ts';
import { SessionPeers } from './peers.ts';
import { CALLBACK_PATH, LOGIN_PATH, LOGOUT_PATH, LoginRoutes, STATUS_PATH } from './routes.ts';
import { BrowserSessions, CREDENTIAL_KEY, loadSigningKey } from './session.ts';

export const name = 'github-login';

/** Services needed before the routes and authentication provider can be registered (dsh 0.2.3+). */
export const inject = ['webServer', 'connection', 'connection.authentication', 'credentials'];

const consoleLogger: Logger = {
  info: (...args) => console.log(...args),
  warn: (...args) => console.warn(...args),
  error: (...args) => console.error(...args),
};

/**
 * Sign in to dsh web with a GitHub App (OAuth 2.0 + PKCE) for an allowlisted
 * set of GitHub users, alongside dsh's native launch-token / QR / pairing login.
 * Inert until DSH_GITHUB_AUTH_CLIENT_ID is set.
 */
export async function apply(ctx: PluginContext, raw?: RawConfig): Promise<void> {
  const logger = ctx.logger ?? consoleLogger;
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
        handler: (_req, res) => {
          res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
          res.end(JSON.stringify({ enabled }));
        },
      }),
    `github-login: ${STATUS_PATH}`,
  );

  if (result.kind === 'disabled') {
    logger.info(`github-login: not configured (${result.reason}); dsh's own sign-in only`);
    return;
  }
  if (result.kind === 'invalid') {
    // Fail closed: no sign-in route exists, dsh's own sign-in still works.
    logger.error(`github-login: disabled, configuration is invalid: ${result.reason}`);
    return;
  }

  const { config } = result;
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
      if (session !== undefined) peers.end(session.key);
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
  logger.info(
    `github-login: sign-in enabled at ${config.publicUrl}${LOGIN_PATH} (${config.allowedUsers.size} allowed user${config.allowedUsers.size === 1 ? '' : 's'})`,
  );
}
