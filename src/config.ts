import { readFileSync } from 'node:fs';

/** Plugin configuration as written in a cordis patch; every field falls back to an env var. */
export interface RawConfig {
  clientId?: string | undefined;
  clientSecretFile?: string | undefined;
  publicUrl?: string | undefined;
  allowedUsers?: string[] | string | undefined;
  sessionDays?: number | string | undefined;
  webUrl?: string | undefined;
  apiUrl?: string | undefined;
}

/**
 * Allowed GitHub logins (lower case), each optionally pinned to the account's
 * numeric id. A login can be renamed and the freed name registered by someone
 * else; a pinned entry only ever admits the account it was pinned to.
 */
export type AllowList = ReadonlyMap<string, number | undefined>;

/** Whether a GitHub account (its current login and numeric id) is allowed. */
export function isAllowed(allowed: AllowList, login: string, id: number): boolean {
  const key = login.toLowerCase();
  if (!allowed.has(key)) return false;
  const pinned = allowed.get(key);
  return pinned === undefined || pinned === id;
}

/** Parse `login` and `login:id` allowlist entries. */
export function parseAllowList(entries: readonly string[]): Map<string, number | undefined> {
  const allowed = new Map<string, number | undefined>();
  for (const entry of entries) {
    const match = /^([^:\s]+?)(?::(\d+))?$/u.exec(entry);
    const login = match?.[1]?.toLowerCase();
    const id = match?.[2] === undefined ? undefined : Number(match[2]);
    if (login === undefined || (id !== undefined && !(Number.isSafeInteger(id) && id > 0))) {
      throw new Error(
        `DSH_GITHUB_AUTH_ALLOWED_USERS entry ${JSON.stringify(entry)} is not \`login\` or \`login:id\``,
      );
    }
    if (allowed.has(login) && allowed.get(login) !== id) {
      throw new Error(`DSH_GITHUB_AUTH_ALLOWED_USERS lists ${login} twice with different ids`);
    }
    allowed.set(login, id);
  }
  return allowed;
}

/** Fully resolved, validated configuration. */
export interface ResolvedConfig {
  clientId: string;
  clientSecret: string;
  /** DSH's own external origin, without a trailing slash. */
  publicUrl: string;
  /** GitHub logins allowed to sign in, optionally pinned to account ids. */
  allowedUsers: AllowList;
  /** Absolute lifetime of this plugin's browser session, in whole days. */
  sessionDays: number;
  /** GitHub web base URL, without a trailing slash. */
  webUrl: string;
  /** GitHub REST API base URL, without a trailing slash. */
  apiUrl: string;
}

export type ConfigResult =
  | { kind: 'disabled'; reason: string }
  | { kind: 'invalid'; reason: string }
  | { kind: 'enabled'; config: ResolvedConfig };

type Env = Record<string, string | undefined>;

const DEFAULT_SESSION_DAYS = 7;
const DEFAULT_WEB_URL = 'https://github.com';
const DEFAULT_API_URL = 'https://api.github.com';

function list(value: string[] | string | undefined): string[] {
  const items = Array.isArray(value) ? value : (value ?? '').split(/[\s,]+/u);
  return items.map((item) => item.trim()).filter((item) => item.length > 0);
}

export function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return host === '127.0.0.1' || host === 'localhost' || host === '[::1]';
}

function parseEndpointUrl(value: string, name: string, requireHttpsUnlessLoopback: boolean): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} is not a URL: ${JSON.stringify(value)}`);
  }
  if (url.username !== '' || url.password !== '') {
    throw new Error(`${name} must not include credentials`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error(`${name} must use https: or http: (got ${url.protocol})`);
  }
  if (requireHttpsUnlessLoopback && url.protocol !== 'https:' && !isLoopbackHost(url.hostname)) {
    throw new Error(`${name} must use https: except on loopback (got ${url.protocol})`);
  }
  if (url.search !== '' || url.hash !== '') {
    throw new Error(`${name} must not carry a query or fragment`);
  }
  return url;
}

/**
 * Inline secrets taken out of an environment, so a later apply in the same
 * process (a Cordis config reload or plugin restart) still finds them.
 */
const takenSecrets = new WeakMap<Env, string>();

/** Remove `DSH_GITHUB_AUTH_CLIENT_SECRET` from `env`, remembering it for later calls. */
function takeInlineSecret(env: Env): string | undefined {
  const value = env.DSH_GITHUB_AUTH_CLIENT_SECRET;
  delete env.DSH_GITHUB_AUTH_CLIENT_SECRET;
  if (value !== undefined) takenSecrets.set(env, value);
  return takenSecrets.get(env);
}

/**
 * Resolve the configuration from the patch values and the environment.
 * Reading the client secret always deletes `DSH_GITHUB_AUTH_CLIENT_SECRET`
 * from `env` so agent subprocesses, which inherit dsh's environment, never see it;
 * the value is kept in memory for the next call with the same `env`.
 */
export function resolveConfig(raw: RawConfig | undefined, env: Env = process.env): ConfigResult {
  const inlineSecret = takeInlineSecret(env);

  const clientId = (raw?.clientId ?? env.DSH_GITHUB_AUTH_CLIENT_ID ?? '').trim();
  if (clientId === '') {
    return { kind: 'disabled', reason: 'DSH_GITHUB_AUTH_CLIENT_ID is not set' };
  }

  try {
    const secretFile = (
      raw?.clientSecretFile ??
      env.DSH_GITHUB_AUTH_CLIENT_SECRET_FILE ??
      ''
    ).trim();
    const trimmedInline = (inlineSecret ?? '').trim();
    if (secretFile !== '' && trimmedInline !== '') {
      throw new Error(
        'both DSH_GITHUB_AUTH_CLIENT_SECRET_FILE and DSH_GITHUB_AUTH_CLIENT_SECRET are set; configure only one',
      );
    }
    const clientSecret =
      secretFile !== '' ? readFileSync(secretFile, 'utf8').trim() : trimmedInline;
    if (clientSecret === '') {
      throw new Error(
        'no client secret: set DSH_GITHUB_AUTH_CLIENT_SECRET_FILE (or DSH_GITHUB_AUTH_CLIENT_SECRET)',
      );
    }

    const publicValue = (raw?.publicUrl ?? env.DSH_GITHUB_AUTH_PUBLIC_URL ?? '').trim();
    if (publicValue === '') {
      throw new Error('DSH_GITHUB_AUTH_PUBLIC_URL is not set');
    }
    if (publicValue.endsWith('/')) {
      throw new Error('DSH_GITHUB_AUTH_PUBLIC_URL must not end with a trailing slash');
    }
    const parsedPublic = parseEndpointUrl(publicValue, 'DSH_GITHUB_AUTH_PUBLIC_URL', false);
    if (parsedPublic.pathname !== '/') {
      throw new Error('DSH_GITHUB_AUTH_PUBLIC_URL must be an origin (dsh is served at the root)');
    }
    const publicUrl = parsedPublic.origin;

    const allowedUsers = parseAllowList(
      list(raw?.allowedUsers ?? env.DSH_GITHUB_AUTH_ALLOWED_USERS),
    );
    if (allowedUsers.size === 0) {
      throw new Error(
        'DSH_GITHUB_AUTH_ALLOWED_USERS is empty; refusing to accept any GitHub login',
      );
    }

    const rawDays = String(raw?.sessionDays ?? env.DSH_GITHUB_AUTH_SESSION_DAYS ?? '').trim();
    const daysValue = rawDays === '' ? String(DEFAULT_SESSION_DAYS) : rawDays;
    const sessionDays = Number(daysValue);
    if (!/^\d+$/u.test(daysValue) || sessionDays < 1 || sessionDays > 365) {
      throw new Error(
        `DSH_GITHUB_AUTH_SESSION_DAYS must be a whole number of days from 1 to 365 (got ${JSON.stringify(daysValue)})`,
      );
    }

    const rawWeb = (raw?.webUrl ?? env.DSH_GITHUB_AUTH_WEB_URL ?? '').trim();
    const webUrl = parseEndpointUrl(
      rawWeb === '' ? DEFAULT_WEB_URL : rawWeb,
      'DSH_GITHUB_AUTH_WEB_URL',
      true,
    ).href.replace(/\/+$/u, '');

    const rawApi = (raw?.apiUrl ?? env.DSH_GITHUB_AUTH_API_URL ?? '').trim();
    const apiUrl = parseEndpointUrl(
      rawApi === '' ? DEFAULT_API_URL : rawApi,
      'DSH_GITHUB_AUTH_API_URL',
      true,
    ).href.replace(/\/+$/u, '');

    return {
      kind: 'enabled',
      config: {
        clientId,
        clientSecret,
        publicUrl,
        allowedUsers,
        sessionDays,
        webUrl,
        apiUrl,
      },
    };
  } catch (error) {
    return { kind: 'invalid', reason: error instanceof Error ? error.message : String(error) };
  }
}
