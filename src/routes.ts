import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { isAllowed, type ResolvedConfig } from './config.ts';
import type {
  AuthenticationRequest,
  Logger,
  PeerAdmission,
  WebAdmission,
  WebAuthPolicy,
  WebAuthRequest,
} from './context.ts';
import { type GitHubOAuthClient, randomToken } from './github.ts';
import type { BrowserSessions } from './session.ts';

export const STATUS_PATH = '/auth/github/status';
export const LOGIN_PATH = '/auth/github/login';
export const CALLBACK_PATH = '/auth/github/callback';
export const LOGOUT_PATH = '/auth/github/logout';
export const NATIVE_LOGIN_PATH = '/?login=native';

const STATE_COOKIE = 'dsh-github-state';
const HOST_STATE_COOKIE = '__Host-dsh-github-state';
const STATE_COOKIE_PATH = '/auth/github';
const STATE_TTL_MS = 10 * 60 * 1000;

/** A login in progress, carried by this browser's signed state cookie: no server-side table to flood. */
interface Pending {
  state: string;
  codeVerifier: string;
  createdAt: number;
}

export interface RouteDeps {
  config: ResolvedConfig;
  github: Pick<GitHubOAuthClient, 'authorizationUrl' | 'completeLogin'>;
  sessions: Pick<BrowserSessions, 'issue' | 'clear'>;
  /** Ends this request's session server-side (its Peer and live connections), if any. */
  signOut?: (req: IncomingMessage) => void;
  authorize: (request: WebAuthRequest, policy: WebAuthPolicy) => WebAdmission | undefined;
  authenticate: (request: AuthenticationRequest) => PeerAdmission;
  logger: Logger;
  now?: () => number;
}

function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/gu, (c) => `&#${c.charCodeAt(0)};`);
}

const SECURITY_HEADERS = {
  'cache-control': 'no-store',
  'content-security-policy':
    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
};

const PAGE_STYLE = [
  ':root{color-scheme:light dark}',
  '*{box-sizing:border-box}',
  'body{font-family:system-ui,-apple-system,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center;padding:1.5rem;background:#f8fafc;color:#0f172a;line-height:1.5}',
  '.card{width:100%;max-width:24rem;background:#fff;border:1px solid #e2e8f0;border-radius:.75rem;padding:2rem;text-align:center;box-shadow:0 1px 3px rgb(0 0 0 / .06)}',
  'h1{margin:0 0 .5rem;font-size:1.25rem;font-weight:600}',
  'p{margin:0 0 1.25rem;font-size:.9375rem;color:#475569}',
  '.btn{display:inline-flex;align-items:center;justify-content:center;gap:.5rem;width:100%;padding:.625rem 1rem;border-radius:.5rem;background:#24292f;color:#fff;font-size:.9375rem;font-weight:600;text-decoration:none}',
  '.btn:hover{background:#1b1f23}',
  '.btn svg{width:1.125rem;height:1.125rem;fill:currentColor;flex:none}',
  '.alt{display:inline-block;margin-top:1rem;font-size:.8125rem;color:#64748b;text-decoration:underline;text-underline-offset:2px}',
  '.alt:hover{color:#0f172a}',
  'a.link{color:#2563eb}',
  '@media(prefers-color-scheme:dark){body{background:#0b0f17;color:#f1f5f9}.card{background:#111827;border-color:#1f2937}p{color:#94a3b8}.btn{background:#f0f6fc;color:#0d1117}.btn:hover{background:#dbe7f3}.alt{color:#94a3b8}.alt:hover{color:#f1f5f9}a.link{color:#60a5fa}}',
].join('');

const GITHUB_MARK =
  '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z"/></svg>';

function renderHtml(title: string, body: string, head = ''): string {
  return (
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">${head}` +
    `<title>${escapeHtml(title)}</title><style>${PAGE_STYLE}</style></head>` +
    `<body><main class="card"><h1>${escapeHtml(title)}</h1>${body}</main></body></html>`
  );
}

function page(
  res: ServerResponse,
  status: number,
  title: string,
  body: string,
  extraHeaders: Record<string, string | string[]> = {},
  headOnly = false,
  head = '',
): void {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'content-type': 'text/html; charset=utf-8',
    ...extraHeaders,
  });
  res.end(headOnly ? undefined : renderHtml(title, body, head));
}

function header(req: IncomingMessage, name: string): string | undefined {
  const value = req.headers[name];
  return Array.isArray(value) ? value[0] : value;
}

function readSingleCookie(req: IncomingMessage, name: string): string | undefined {
  const raw = header(req, 'cookie');
  if (raw === undefined) return undefined;
  let found: string | undefined;
  for (const part of raw.split(';')) {
    const at = part.indexOf('=');
    if (at !== -1 && part.slice(0, at).trim() === name) {
      if (found !== undefined) return undefined;
      found = part.slice(at + 1).trim();
    }
  }
  return found;
}

function sameToken(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

const digest = (text: string) => createHash('sha256').update(text).digest('base64url');

/**
 * Cookies dsh's own sign-in methods set: the launch-token cookie
 * `dsh-auth-<sha256(host)>` and the QR/pairing cookie `dsh-remote-<sha256(origin)>`
 * (covering both HTTP behind a TLS proxy and direct HTTPS listeners).
 */
export function dshCookieNames(host: string): string[] {
  const normalized = host.toLowerCase();
  const names = [`dsh-auth-${digest(normalized)}`];
  for (const scheme of ['http', 'https'] as const) {
    try {
      names.push(`dsh-remote-${digest(new URL(`${scheme}://${normalized}`).origin)}`);
    } catch {
      // Unparseable Host header; fall back to dsh-auth-* only.
    }
  }
  return names;
}

export class LoginRoutes {
  /** Signs state cookies; per process, since a login in progress need not survive a restart. */
  private readonly stateKey = randomBytes(32);
  private readonly publicHost: string;
  private readonly secure: boolean;
  private readonly stateCookieName: string;
  private readonly stateCookiePath: string;
  private readonly redirectUri: string;
  private readonly now: () => number;
  private readonly deps: RouteDeps;

  constructor(deps: RouteDeps) {
    this.deps = deps;
    const url = new URL(deps.config.publicUrl);
    this.publicHost = url.host;
    this.secure = url.protocol === 'https:';
    this.stateCookieName = this.secure ? HOST_STATE_COOKIE : STATE_COOKIE;
    // RFC 6265bis requires `Path=/` for `__Host-` cookies.
    this.stateCookiePath = this.secure ? '/' : STATE_COOKIE_PATH;
    this.redirectUri = `${deps.config.publicUrl}${CALLBACK_PATH}`;
    this.now = deps.now ?? Date.now;
  }

  /** Requests must arrive under the configured public authority: the cookie we mint is bound to it. */
  private hostMatches(req: IncomingMessage): boolean {
    return (header(req, 'host') ?? '').toLowerCase() === this.publicHost.toLowerCase();
  }

  private stateCookie(value: string, maxAgeSeconds: number): string {
    return `${this.stateCookieName}=${value}; Max-Age=${maxAgeSeconds}; Path=${this.stateCookiePath}; HttpOnly; SameSite=Lax${this.secure ? '; Secure' : ''}`;
  }

  private signState(body: string): string {
    return createHmac('sha256', this.stateKey).update(body).digest('base64url');
  }

  /** `<state>.<code_verifier>.<createdAt>.<HMAC>`: base64url parts, so `.` never occurs inside one. */
  private sealPending(entry: Pending): string {
    const body = `${entry.state}.${entry.codeVerifier}.${entry.createdAt}`;
    return `${body}.${this.signState(body)}`;
  }

  private openPending(value: string): Pending | undefined {
    const parts = value.split('.');
    const [state, codeVerifier, createdAt, mac] = parts;
    if (parts.length !== 4 || !state || !codeVerifier || !createdAt || !mac) return undefined;
    if (!/^\d+$/u.test(createdAt)) return undefined;
    if (!sameToken(mac, this.signState(`${state}.${codeVerifier}.${createdAt}`))) return undefined;
    return { state, codeVerifier, createdAt: Number(createdAt) };
  }

  private wrongHost(res: ServerResponse, headOnly = false): void {
    page(
      res,
      403,
      'Wrong address',
      `<p>Sign-in is only available at <a class="link" href="${escapeHtml(this.deps.config.publicUrl)}${LOGIN_PATH}">${escapeHtml(this.deps.config.publicUrl)}</a>.</p>`,
      {},
      headOnly,
    );
  }

  private renderSignInPage(req: IncomingMessage, res: ServerResponse): void {
    page(
      res,
      401,
      'Sign in',
      '<p>Sign in with an authorized GitHub account to access DeepSeek Harness.</p>' +
        `<a class="btn" href="${LOGIN_PATH}">${GITHUB_MARK}Login with GitHub</a>` +
        `<a class="alt" href="${NATIVE_LOGIN_PATH}">Sign in with launch token or device pairing</a>`,
      {},
      req.method === 'HEAD',
    );
  }

  private denied(res: ServerResponse, reason: string, detail?: unknown): void {
    this.deps.logger.warn(
      `github-login: login refused: ${reason}`,
      ...(detail === undefined ? [] : [detail]),
    );
    page(
      res,
      403,
      'Sign-in refused',
      `<p>Your GitHub sign-in could not be completed or your account is not authorized.</p>` +
        `<a class="btn" href="${LOGIN_PATH}">${GITHUB_MARK}Try again with GitHub</a>` +
        `<a class="alt" href="${NATIVE_LOGIN_PATH}">Sign in with launch token or device pairing</a>`,
      { 'set-cookie': this.stateCookie('', 0) },
    );
  }

  /** GET /auth/github/login: start the GitHub App OAuth 2.0 + PKCE flow. */
  login = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { allow: 'GET, HEAD' }).end();
      return;
    }
    if (!this.hostMatches(req)) {
      this.wrongHost(res, req.method === 'HEAD');
      return;
    }
    const entry: Pending = {
      state: randomToken(),
      codeVerifier: randomToken(48),
      createdAt: this.now(),
    };
    const location = this.deps.github.authorizationUrl({
      redirectUri: this.redirectUri,
      state: entry.state,
      codeVerifier: entry.codeVerifier,
    });
    res.writeHead(302, {
      ...SECURITY_HEADERS,
      location,
      'set-cookie': this.stateCookie(this.sealPending(entry), STATE_TTL_MS / 1000),
    });
    res.end();
  };

  /** GET /auth/github/callback: finish the OAuth exchange and issue our signed session cookie. */
  callback = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (req.method !== 'GET') {
      res.writeHead(405, { allow: 'GET' }).end();
      return;
    }
    if (!this.hostMatches(req)) {
      this.wrongHost(res);
      return;
    }
    const rawUrl = req.url ?? '/';
    if (!rawUrl.startsWith('/') || rawUrl.startsWith('//')) {
      this.denied(res, 'invalid callback url');
      return;
    }
    let url: URL;
    try {
      url = new URL(rawUrl, this.deps.config.publicUrl);
    } catch {
      this.denied(res, 'invalid callback url');
      return;
    }
    const state = url.searchParams.get('state') ?? '';
    // The state must match the login this browser started (login CSRF). Every answer
    // below clears the cookie, and GitHub accepts a code only once (replay).
    const entry = this.openPending(readSingleCookie(req, this.stateCookieName) ?? '');
    if (entry === undefined || state === '' || !sameToken(state, entry.state)) {
      this.denied(res, 'unknown or mismatched state');
      return;
    }
    const now = this.now();
    if (entry.createdAt > now || now - entry.createdAt > STATE_TTL_MS) {
      this.denied(res, 'login took too long');
      return;
    }
    const error = url.searchParams.get('error');
    if (error !== null) {
      // Anyone holding a state cookie can send this parameter: quote it so a
      // newline or control character cannot forge a log line, and cap its length.
      this.denied(res, `GitHub returned error=${JSON.stringify(error.slice(0, 100))}`);
      return;
    }
    const code = url.searchParams.get('code');
    if (code === null || code === '') {
      this.denied(res, 'no authorization code');
      return;
    }

    let identity: Awaited<ReturnType<GitHubOAuthClient['completeLogin']>>;
    try {
      identity = await this.deps.github.completeLogin({
        code,
        redirectUri: this.redirectUri,
        codeVerifier: entry.codeVerifier,
      });
    } catch (cause) {
      this.denied(res, 'token exchange or user lookup failed', cause);
      return;
    }

    const login = identity.login.toLowerCase();
    const allowed = this.deps.config.allowedUsers;
    if (!isAllowed(allowed, login, identity.id)) {
      this.denied(
        res,
        allowed.has(login)
          ? `${identity.login} (id ${identity.id}) is not the account DSH_GITHUB_AUTH_ALLOWED_USERS pins that login to`
          : `${identity.login} (id ${identity.id}) is not in DSH_GITHUB_AUTH_ALLOWED_USERS`,
      );
      return;
    }

    this.deps.logger.info(
      `github-login: ${identity.login} (id ${identity.id}) signed in` +
        (allowed.get(login) === undefined
          ? `; pin this account with ${login}:${identity.id} in DSH_GITHUB_AUTH_ALLOWED_USERS`
          : ''),
    );
    // Not a 303 to `/`: a redirect would continue the navigation that started on
    // github.com, so the browser would send `/` with `Sec-Fetch-Site: cross-site`
    // and dsh's `webserver/authorize` fence would answer 403. A refresh issued by
    // this same-origin page starts a new, same-origin navigation instead.
    page(
      res,
      200,
      'Signed in',
      `<p>Signed in as ${escapeHtml(identity.login)}.</p><a class="btn" href="/">Continue to DeepSeek Harness</a>`,
      { 'set-cookie': [this.stateCookie('', 0), this.deps.sessions.issue(login, identity.id)] },
      false,
      '<meta http-equiv="refresh" content="0;url=/">',
    );
  };

  /** POST /auth/github/logout: revoke this session, clear this plugin's and dsh's cookies, and 303 to `/`. */
  logout = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (req.method !== 'POST') {
      res.writeHead(405, { allow: 'POST' }).end();
      return;
    }
    if (!this.hostMatches(req)) {
      this.wrongHost(res);
      return;
    }
    const host = header(req, 'host') ?? '';
    this.deps.signOut?.(req);
    res.writeHead(303, {
      ...SECURITY_HEADERS,
      location: '/',
      'set-cookie': [
        this.deps.sessions.clear(),
        this.stateCookie('', 0),
        ...(host === ''
          ? []
          : dshCookieNames(host).map(
              (name) =>
                `${name}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax${this.secure ? '; Secure' : ''}`,
            )),
      ],
    });
    res.end();
  };

  /**
   * `webserver/request` waterfall hook:
   * 1. Lets GitHub's (or same-site GHES's) top-level navigation redirect reach
   *    `/auth/github/callback` while still enforcing dsh's Host/Origin request-source fence.
   * 2. Shows our 401 "Login with GitHub" page on unauthenticated `GET`/`HEAD` `/`
   *    requests to `publicUrl` without colliding with `dsh-client-remote-connection`'s
   *    exact `/` route.
   */
  requestHook = async (
    req: IncomingMessage,
    res: ServerResponse,
    next: () => Promise<void>,
  ): Promise<void> => {
    const rawUrl = req.url ?? '/';
    if (!rawUrl.startsWith('/') || rawUrl.startsWith('//')) {
      await next();
      return;
    }
    const queryAt = rawUrl.indexOf('?');
    const rawPath = queryAt === -1 ? rawUrl : rawUrl.slice(0, queryAt);
    const reqHost = header(req, 'host') ?? '';
    const scheme = (req.socket as { encrypted?: boolean } | undefined)?.encrypted
      ? 'https'
      : 'http';
    let url: URL;
    try {
      url = new URL(rawUrl, reqHost !== '' ? `${scheme}://${reqHost}` : 'http://dsh.invalid');
    } catch {
      try {
        url = new URL(rawUrl, 'http://dsh.invalid');
      } catch {
        await next();
        return;
      }
    }
    if (url.pathname !== rawPath) {
      await next();
      return;
    }

    // Top-level OAuth redirect from GitHub (cross-site) or same-site GHES carries
    // `Sec-Fetch-Site: cross-site|same-site` + `Sec-Fetch-Mode: navigate`, which dsh's
    // default `webserver/authorize` fence rejects. Enforce Host and Origin via
    // `webserver/authorize` without `sec-fetch-site`, then hand off to `callback`
    // (which enforces `Host`, the signed state cookie, and PKCE).
    const site = header(req, 'sec-fetch-site');
    const dest = header(req, 'sec-fetch-dest');
    if (
      req.method === 'GET' &&
      url.pathname === CALLBACK_PATH &&
      (site === 'cross-site' || site === 'same-site') &&
      header(req, 'sec-fetch-mode') === 'navigate' &&
      (dest === undefined || dest === 'document')
    ) {
      const disconnected = new AbortController();
      const onClose = (): void => {
        disconnected.abort();
      };
      res.once('close', onClose);
      try {
        const { 'sec-fetch-site': _ignored, ...fenceHeaders } = req.headers;
        const fence = this.deps.authorize(
          {
            headers: fenceHeaders,
            method: req.method,
            url,
            transport: 'http',
            signal: disconnected.signal,
            socket: req.socket,
          },
          'anonymous',
        );
        if (disconnected.signal.aborted || req.socket?.destroyed || res.destroyed) return;
        if (fence?.kind === 'deny') {
          res.writeHead(fence.status, { 'cache-control': 'no-store' });
          res.end();
          return;
        }
        await this.callback(req, res);
      } finally {
        res.off('close', onClose);
      }
      return;
    }

    if (
      (req.method !== 'GET' && req.method !== 'HEAD') ||
      url.pathname !== '/' ||
      !this.hostMatches(req) ||
      url.searchParams.has('token') ||
      url.searchParams.getAll('login').some((mode) => mode === 'qr' || mode === 'native')
    ) {
      await next();
      return;
    }

    const disconnected = new AbortController();
    const onClose = (): void => {
      disconnected.abort();
    };
    res.once('close', onClose);
    try {
      const fence = this.deps.authorize(
        {
          headers: req.headers,
          method: req.method,
          url,
          transport: 'http',
          signal: disconnected.signal,
          socket: req.socket,
        },
        'anonymous',
      );
      if (disconnected.signal.aborted || req.socket?.destroyed || res.destroyed) return;
      if (fence?.kind === 'deny') {
        res.writeHead(fence.status, { 'cache-control': 'no-store' });
        res.end();
        return;
      }

      const admission = this.deps.authenticate({
        headers: req.headers,
        method: req.method,
        url: url.href,
        signal: disconnected.signal,
        socket: req.socket,
      });
      if ('peer' in admission) {
        await next();
        return;
      }
      if (admission.rejection !== 401) {
        res.writeHead(admission.rejection, {
          ...SECURITY_HEADERS,
          'content-type': 'text/plain; charset=utf-8',
        });
        res.end(req.method === 'HEAD' ? undefined : 'authentication unavailable');
        return;
      }
      this.renderSignInPage(req, res);
    } finally {
      res.off('close', onClose);
    }
  };
}
