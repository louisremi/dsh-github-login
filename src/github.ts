/**
 * Minimal GitHub App OAuth 2.0 + PKCE (S256) client. Zero runtime dependencies.
 * The user access token is used once for `GET /user`, then revoked at GitHub.
 */
import { createHash, randomBytes } from 'node:crypto';

const FETCH_TIMEOUT_MS = 15_000;
const USER_AGENT = 'dsh-github-login';
const GITHUB_API_VERSION = '2022-11-28';

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

export function pkceChallenge(codeVerifier: string): string {
  return createHash('sha256').update(codeVerifier).digest('base64url');
}

export interface AuthorizeParams {
  redirectUri: string;
  state: string;
  codeVerifier: string;
}

export interface CompleteLoginParams {
  code: string;
  redirectUri: string;
  codeVerifier: string;
}

export interface GitHubIdentity {
  login: string;
  /** The account's numeric id: unlike the login, it never changes or passes to someone else. */
  id: number;
}

export class GitHubOAuthClient {
  private readonly webUrl: string;
  private readonly apiUrl: string;
  private readonly clientId: string;
  private readonly clientSecret: string;
  private readonly warn: (message: string, detail?: unknown) => void;

  constructor(
    webUrl: string,
    apiUrl: string,
    clientId: string,
    clientSecret: string,
    warn: (message: string, detail?: unknown) => void = () => {},
  ) {
    this.webUrl = webUrl;
    this.apiUrl = apiUrl;
    this.clientId = clientId;
    this.clientSecret = clientSecret;
    this.warn = warn;
  }

  authorizationUrl(params: AuthorizeParams): string {
    const url = new URL(`${this.webUrl}/login/oauth/authorize`);
    url.searchParams.set('client_id', this.clientId);
    url.searchParams.set('redirect_uri', params.redirectUri);
    url.searchParams.set('state', params.state);
    url.searchParams.set('code_challenge', pkceChallenge(params.codeVerifier));
    url.searchParams.set('code_challenge_method', 'S256');
    return url.href;
  }

  async completeLogin(params: CompleteLoginParams): Promise<GitHubIdentity> {
    const body = new URLSearchParams({
      client_id: this.clientId,
      client_secret: this.clientSecret,
      code: params.code,
      redirect_uri: params.redirectUri,
      code_verifier: params.codeVerifier,
    });
    const tokenRes = await fetch(`${this.webUrl}/login/oauth/access_token`, {
      method: 'POST',
      headers: {
        accept: 'application/json',
        'content-type': 'application/x-www-form-urlencoded',
        'user-agent': USER_AGENT,
      },
      body: body.toString(),
      redirect: 'error',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!tokenRes.ok) {
      await tokenRes.body?.cancel();
      throw new Error(`GitHub token exchange failed with HTTP ${tokenRes.status}`);
    }
    const tokenPayload = (await tokenRes.json()) as {
      access_token?: unknown;
      error?: unknown;
      error_description?: unknown;
    } | null;
    if (typeof tokenPayload !== 'object' || tokenPayload === null) {
      throw new Error('GitHub token exchange returned an invalid JSON payload');
    }
    if (typeof tokenPayload.error === 'string' && tokenPayload.error !== '') {
      const detail =
        typeof tokenPayload.error_description === 'string' && tokenPayload.error_description !== ''
          ? `: ${tokenPayload.error_description}`
          : '';
      throw new Error(`GitHub token exchange returned error=${tokenPayload.error}${detail}`);
    }
    if (typeof tokenPayload.access_token !== 'string' || tokenPayload.access_token.trim() === '') {
      throw new Error('GitHub token exchange response did not contain an access_token');
    }
    const accessToken = tokenPayload.access_token;
    try {
      return await this.fetchIdentity(accessToken);
    } finally {
      await this.revoke(accessToken);
    }
  }

  /**
   * Revoke a user access token so it stops working at GitHub at once, instead
   * of when it expires (about 8 hours for GitHub App user tokens). Best effort:
   * a failure is reported, never thrown, as the sign-in itself was valid.
   */
  private async revoke(accessToken: string): Promise<void> {
    try {
      const res = await fetch(
        `${this.apiUrl}/applications/${encodeURIComponent(this.clientId)}/token`,
        {
          method: 'DELETE',
          headers: {
            authorization: `Basic ${Buffer.from(`${this.clientId}:${this.clientSecret}`).toString('base64')}`,
            accept: 'application/vnd.github+json',
            'content-type': 'application/json',
            'x-github-api-version': GITHUB_API_VERSION,
            'user-agent': USER_AGENT,
          },
          body: JSON.stringify({ access_token: accessToken }),
          redirect: 'error',
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        },
      );
      await res.body?.cancel();
      if (res.status !== 204) throw new Error(`HTTP ${res.status}`);
    } catch (error) {
      this.warn(
        'github-login: could not revoke the GitHub user access token; it stays valid until it expires:',
        error instanceof Error ? error.message : error,
      );
    }
  }

  private async fetchIdentity(accessToken: string): Promise<GitHubIdentity> {
    const userRes = await fetch(`${this.apiUrl}/user`, {
      method: 'GET',
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: 'application/vnd.github+json',
        'x-github-api-version': GITHUB_API_VERSION,
        'user-agent': USER_AGENT,
      },
      redirect: 'error',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!userRes.ok) {
      await userRes.body?.cancel();
      throw new Error(`GitHub GET /user failed with HTTP ${userRes.status}`);
    }
    const userPayload = (await userRes.json()) as { login?: unknown; id?: unknown } | null;
    if (typeof userPayload !== 'object' || userPayload === null) {
      throw new Error('GitHub GET /user returned an invalid JSON payload');
    }
    if (typeof userPayload.login !== 'string' || userPayload.login.trim() === '') {
      throw new Error('GitHub GET /user response did not contain a valid login');
    }
    if (
      typeof userPayload.id !== 'number' ||
      !Number.isSafeInteger(userPayload.id) ||
      userPayload.id <= 0
    ) {
      throw new Error('GitHub GET /user response did not contain a valid id');
    }
    return { login: userPayload.login.trim(), id: userPayload.id };
  }
}
