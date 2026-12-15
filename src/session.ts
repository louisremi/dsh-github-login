/**
 * This plugin's own browser session: a stateless HMAC-SHA256 signed cookie that
 * dsh accepts through a registered `AuthenticationProvider` (`connection.authentication`).
 *
 * Cookie: `[__Host-]dsh-github-<b64url sha256(authority)>=v1.<b64url payload>.<b64url HMAC-SHA256>`,
 * where the payload is `{ authority, login, id, jti, iat, exp }` (times in milliseconds). On `https:`
 * origins the `__Host-` prefix prevents sibling-subdomain cookie tossing. The signing key lives in
 * dsh's credential store (`github-login/browser-session`): deleting that record and restarting dsh
 * revokes every session.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { type AllowList, isAllowed } from './config.ts';
import type { CredentialRecord, CredentialStore, HeadersLike } from './context.ts';

export const CREDENTIAL_KEY = 'github-login/browser-session';
const VERSION = 1;
const SECRET_BYTES = 32;
const JTI_BYTES = 16;
const DAY_MS = 86_400_000;

interface Payload {
  authority: string;
  login: string;
  /** GitHub account id, so a session never outlives a pin added for another account. */
  id: number;
  /** Per-session random id so two sessions minted in the same millisecond never share a key. */
  jti: string;
  iat: number;
  exp: number;
}

function readSecret(record: CredentialRecord | undefined): Buffer | undefined {
  if (record === undefined) return undefined;
  const payload = record.payload as { version?: unknown; secret?: unknown } | null;
  if (
    record.kind !== 'grant' ||
    typeof payload !== 'object' ||
    payload === null ||
    payload.version !== VERSION ||
    typeof payload.secret !== 'string'
  ) {
    throw new Error(`credential ${CREDENTIAL_KEY} has an unsupported format`);
  }
  const secret = Buffer.from(payload.secret, 'base64url');
  if (secret.byteLength !== SECRET_BYTES || secret.toString('base64url') !== payload.secret) {
    throw new Error(`credential ${CREDENTIAL_KEY} holds an invalid signing key`);
  }
  return secret;
}

/** Load the signing key, creating it atomically on first start; an existing key is never replaced. */
export async function loadSigningKey(credentials: CredentialStore): Promise<Buffer> {
  const fresh: CredentialRecord = {
    kind: 'grant',
    payload: { version: VERSION, secret: randomBytes(SECRET_BYTES).toString('base64url') },
  };
  // dsh's CredentialProvider.modifyRecord contract: returning `undefined` from
  // `mutate` leaves the entry untouched and resolves to the current record. So an
  // existing key is returned as is, without rewriting the credentials file.
  const stored = await credentials.modifyRecord(CREDENTIAL_KEY, async (current) => {
    if (current === undefined) return fresh;
    readSecret(current); // a corrupt record fails start-up instead of being overwritten
    return undefined;
  });
  const secret = readSecret(stored);
  if (secret === undefined) throw new Error(`credential ${CREDENTIAL_KEY} was not saved`);
  return secret;
}

function header(headers: HeadersLike, name: string): string | undefined {
  if (typeof (headers as Headers).get === 'function') {
    return (headers as Headers).get(name) ?? undefined;
  }
  const record = headers as Record<string, string | readonly string[] | undefined>;
  const lower = name.toLowerCase();
  let value = record[lower];
  if (value === undefined) {
    for (const [k, v] of Object.entries(record)) {
      if (k.toLowerCase() === lower) {
        value = v;
        break;
      }
    }
  }
  if (typeof value === 'string') return value;
  if (value === undefined) return undefined;
  return lower === 'cookie' ? value.join('; ') : value[0];
}

/** The cookie name for an authority (`host[:port]`, lower case); `__Host-` prefixed on `https:`. */
export function sessionCookieName(authority: string, secure = false): string {
  return `${secure ? '__Host-' : ''}dsh-github-${createHash('sha256').update(authority).digest('base64url')}`;
}

export interface SessionOptions {
  /** dsh's external origin; sessions are bound to its authority. */
  publicUrl: string;
  /** Absolute session lifetime in whole days. */
  sessionDays: number;
  /** Checked on every request, so removing or re-pinning a login revokes its sessions at once. */
  allowedUsers: AllowList;
  now?: () => number;
}

/** A verified session: the GitHub account, and what identifies this one cookie. */
export interface VerifiedSession {
  login: string;
  id: number;
  exp: number;
  /** The cookie's signature: unique to each issued session. */
  key: string;
}

export class BrowserSessions {
  private readonly authority: string;
  private readonly secure: boolean;
  private readonly lifetimeMs: number;
  private readonly now: () => number;
  private readonly key: Buffer;
  private readonly options: SessionOptions;
  /** Signed-out session keys kept until their expiry so replayed cookies cannot resurrect a Peer. */
  private readonly revoked = new Map<string, number>();
  readonly cookieName: string;

  constructor(key: Buffer, options: SessionOptions) {
    this.key = key;
    this.options = options;
    const url = new URL(options.publicUrl);
    this.authority = url.host.toLowerCase();
    this.secure = url.protocol === 'https:';
    this.lifetimeMs = options.sessionDays * DAY_MS;
    this.now = options.now ?? Date.now;
    this.cookieName = sessionCookieName(this.authority, this.secure);
  }

  private sign(body: string): Buffer {
    return createHmac('sha256', this.key).update(body).digest();
  }

  private attributes(maxAgeSeconds: number): string {
    return `Max-Age=${maxAgeSeconds}; Path=/; HttpOnly; SameSite=Lax${this.secure ? '; Secure' : ''}`;
  }

  /** Set-Cookie for a verified, allowed GitHub account. */
  issue(login: string, id: number): string {
    const iat = this.now();
    const exp = iat + this.lifetimeMs;
    const payload: Payload = {
      authority: this.authority,
      login: login.toLowerCase(),
      id,
      jti: randomBytes(JTI_BYTES).toString('base64url'),
      iat,
      exp,
    };
    const body = `v${VERSION}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}`;
    const value = `${body}.${this.sign(body).toString('base64url')}`;
    return `${this.cookieName}=${value}; ${this.attributes(this.lifetimeMs / 1000)}; Expires=${new Date(exp).toUTCString()}`;
  }

  /** Set-Cookie that drops this browser's session. */
  clear(): string {
    return `${this.cookieName}=; ${this.attributes(0)}`;
  }

  /** Revoke a verified session in memory until it expires so replaying its cookie fails. */
  revoke(key: string, exp: number): void {
    this.pruneRevoked();
    if (exp > this.now()) this.revoked.set(key, exp);
  }

  /** Drop expired entries from the in-memory revocation table. */
  pruneRevoked(): void {
    const now = this.now();
    for (const [key, exp] of this.revoked) {
      if (exp <= now) this.revoked.delete(key);
    }
  }

  /** The signed-in GitHub login, or undefined. Never throws: dsh calls this on every request. */
  verify(request: { headers: HeadersLike }): string | undefined {
    return this.verifySession(request)?.login;
  }

  /** The verified session, or undefined. Never throws. */
  verifySession(request: { headers: HeadersLike }): VerifiedSession | undefined {
    try {
      if ((header(request.headers, 'host') ?? '').toLowerCase() !== this.authority) {
        return undefined;
      }
      const values = (header(request.headers, 'cookie') ?? '')
        .split(';')
        .map((part) => part.trim())
        .filter((part) => part.startsWith(`${this.cookieName}=`));
      if (values.length !== 1) return undefined;
      const parts = (values[0] ?? '').slice(this.cookieName.length + 1).split('.');
      const [version, encoded, signature] = parts;
      if (parts.length !== 3 || version !== `v${VERSION}` || !encoded || !signature) {
        return undefined;
      }
      // Compare canonical base64url strings directly so non-base64url noise or
      // trailing-bit variants cannot pass verification and forge distinct session keys.
      const expected = this.sign(`${version}.${encoded}`).toString('base64url');
      const suppliedBuf = Buffer.from(signature);
      const expectedBuf = Buffer.from(expected);
      if (
        suppliedBuf.byteLength !== expectedBuf.byteLength ||
        !timingSafeEqual(suppliedBuf, expectedBuf)
      ) {
        return undefined;
      }
      const now = this.now();
      const revokedUntil = this.revoked.get(expected);
      if (revokedUntil !== undefined) {
        if (revokedUntil > now) return undefined;
        this.revoked.delete(expected);
      }
      const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as Payload;
      if (
        typeof payload !== 'object' ||
        payload === null ||
        payload.authority !== this.authority ||
        typeof payload.login !== 'string' ||
        !Number.isSafeInteger(payload.id) ||
        payload.id <= 0 ||
        typeof payload.jti !== 'string' ||
        payload.jti.length === 0 ||
        !Number.isSafeInteger(payload.iat) ||
        !Number.isSafeInteger(payload.exp) ||
        payload.iat > now ||
        payload.exp <= now ||
        payload.exp - payload.iat > this.lifetimeMs ||
        !isAllowed(this.options.allowedUsers, payload.login, payload.id)
      ) {
        return undefined;
      }
      return { login: payload.login, id: payload.id, exp: payload.exp, key: expected };
    } catch {
      return undefined;
    }
  }
}
