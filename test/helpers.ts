import { createHash } from 'node:crypto';
import { createServer, type IncomingMessage, request, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { parseAllowList, type ResolvedConfig } from '../src/config.ts';
import type { CredentialRecord, CredentialStore, Logger, WebRequestHook } from '../src/context.ts';
import { CREDENTIAL_KEY } from '../src/session.ts';

/**
 * An in-memory stand-in for dsh's credential provider (`modifyRecord` only),
 * with its contract: `mutate` returning `undefined` leaves the record and
 * resolves to the current one. e2e/dsh.e2e.ts checks the real store on restart.
 */
export function fakeCredentials(initial?: CredentialRecord): CredentialStore & {
  records: Map<string, CredentialRecord>;
} {
  const records = new Map<string, CredentialRecord>();
  if (initial !== undefined) records.set(CREDENTIAL_KEY, initial);
  return {
    records,
    async modifyRecord(key, mutate) {
      const next = await mutate(records.get(key));
      if (next !== undefined) records.set(key, next);
      return records.get(key);
    },
  };
}

export const silentLogger = (): Logger & { lines: string[] } => {
  const lines: string[] = [];
  const push = (...args: unknown[]) => {
    lines.push(args.map(String).join(' '));
  };
  return { lines, info: push, warn: push, error: push };
};

export function config(overrides: Partial<ResolvedConfig> = {}): ResolvedConfig {
  return {
    clientId: 'Iv1.test',
    clientSecret: 'client-secret',
    publicUrl: 'https://dsh.example',
    allowedUsers: parseAllowList(['octocat']),
    sessionDays: 7,
    webUrl: 'https://github.com',
    apiUrl: 'https://api.github.com',
    ...overrides,
  };
}

/** A minimal GitHub OAuth + REST API mock server on 127.0.0.1. */
export class MockGitHub {
  baseUrl = '';
  clientId = 'Iv1.test';
  clientSecret = 'client-secret';
  login = 'octocat';
  /** Numeric account id `GET /user` reports alongside `login`. */
  id = 1;
  tokenError: { status?: number; body: Record<string, unknown> } | undefined;
  tokenRedirect: string | undefined;
  userError: { status: number; body: Record<string, unknown> } | undefined;
  userRedirect: string | undefined;
  userPayloadOverride: Record<string, unknown> | undefined;
  /** Status `DELETE /applications/{client_id}/token` answers instead of revoking. */
  revokeError: number | undefined;
  readonly codes = new Map<string, { challenge: string; redirectUri: string }>();
  readonly tokens = new Map<string, { login: string; id: number }>();
  tokenRequests: Array<{ form: URLSearchParams; headers: IncomingMessage['headers'] }> = [];
  userRequests: Array<{ headers: IncomingMessage['headers'] }> = [];
  revoked: string[] = [];

  private server = createServer((req, res) => {
    this.handle(req, res).catch((error) => {
      res.writeHead(500).end(String(error));
    });
  });

  async start(): Promise<this> {
    await new Promise<void>((resolve) => this.server.listen(0, '127.0.0.1', resolve));
    this.baseUrl = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
    return this;
  }

  stop(): Promise<void> {
    return new Promise((resolve) => this.server.close(() => resolve()));
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', this.baseUrl);
    const json = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    };

    if (req.method === 'POST' && url.pathname === '/login/oauth/access_token') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const form = new URLSearchParams(body);
      this.tokenRequests.push({ form, headers: req.headers });
      if (this.tokenRedirect !== undefined) {
        res.writeHead(307, { location: this.tokenRedirect }).end();
        return;
      }
      if (this.tokenError !== undefined) {
        return json(this.tokenError.status ?? 200, this.tokenError.body);
      }
      if (
        form.get('client_id') !== this.clientId ||
        form.get('client_secret') !== this.clientSecret
      ) {
        return json(200, {
          error: 'incorrect_client_credentials',
          error_description: 'The client_id and/or client_secret passed are incorrect.',
        });
      }
      const code = form.get('code') ?? '';
      const grant = this.codes.get(code);
      if (grant === undefined || grant.redirectUri !== form.get('redirect_uri')) {
        return json(200, {
          error: 'bad_verification_code',
          error_description: 'The code passed is incorrect or expired.',
        });
      }
      this.codes.delete(code);
      const challenge = createHash('sha256')
        .update(form.get('code_verifier') ?? '')
        .digest('base64url');
      if (challenge !== grant.challenge) {
        return json(200, {
          error: 'bad_verification_code',
          error_description: 'PKCE verification failed.',
        });
      }
      const accessToken = `ghu_${this.tokens.size}_${Math.random().toString(36).slice(2)}`;
      this.tokens.set(accessToken, { login: this.login, id: this.id });
      return json(200, {
        access_token: accessToken,
        token_type: 'bearer',
        scope: '',
      });
    }

    if (req.method === 'GET' && url.pathname === '/user') {
      this.userRequests.push({ headers: req.headers });
      if (this.userRedirect !== undefined) {
        res.writeHead(307, { location: this.userRedirect }).end();
        return;
      }
      if (this.userError !== undefined) {
        return json(this.userError.status, this.userError.body);
      }
      const auth = req.headers.authorization ?? '';
      const token = auth.startsWith('Bearer ') ? auth.slice('Bearer '.length) : '';
      const account = this.tokens.get(token);
      if (account === undefined) {
        return json(401, { message: 'Bad credentials' });
      }
      if (this.userPayloadOverride !== undefined) {
        return json(200, this.userPayloadOverride);
      }
      return json(200, { id: account.id, login: account.login, name: 'Test User' });
    }

    if (req.method === 'DELETE' && url.pathname === `/applications/${this.clientId}/token`) {
      let body = '';
      for await (const chunk of req) body += chunk;
      const basic = Buffer.from(`${this.clientId}:${this.clientSecret}`).toString('base64');
      if (req.headers.authorization !== `Basic ${basic}`) {
        return json(404, { message: 'Not Found' });
      }
      if (this.revokeError !== undefined) return json(this.revokeError, { message: 'nope' });
      const token = String((JSON.parse(body) as { access_token?: unknown }).access_token ?? '');
      if (!this.tokens.delete(token)) return json(404, { message: 'Not Found' });
      this.revoked.push(token);
      res.writeHead(204).end();
      return;
    }

    res.writeHead(404).end();
  }

  /** Simulate the user approving the login at the authorize URL; returns the callback URL. */
  approve(authorizeUrl: string): string {
    const url = new URL(authorizeUrl);
    const code = `code-${this.codes.size}-${Math.random().toString(36).slice(2)}`;
    this.codes.set(code, {
      challenge: url.searchParams.get('code_challenge') ?? '',
      redirectUri: url.searchParams.get('redirect_uri') ?? '',
    });
    const back = new URL(url.searchParams.get('redirect_uri') ?? '');
    back.searchParams.set('code', code);
    back.searchParams.set('state', url.searchParams.get('state') ?? '');
    return back.href;
  }
}

export interface CallResult {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

/** Run a route handler against a real node:http server; returns status, headers and body. */
export async function call(
  handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>,
  input: { path: string; method?: string; headers?: Record<string, string> },
): Promise<CallResult> {
  const server = createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch((error) => {
      if (!res.headersSent) res.writeHead(500);
      res.end(String(error));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  try {
    return await new Promise((resolve, reject) => {
      const req = request(
        {
          host: '127.0.0.1',
          port,
          path: input.path,
          method: input.method ?? 'GET',
          headers: input.headers,
        },
        (res) => {
          let body = '';
          res.on('data', (chunk) => {
            body += chunk;
          });
          res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
        },
      );
      req.on('error', reject);
      req.end();
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

/** Run a `webserver/request` waterfall hook against a real node:http server. */
export async function callHook(
  hook: WebRequestHook,
  input: { path: string; method?: string; headers?: Record<string, string> },
  nextHandler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void> = (
    _req,
    res,
  ) => {
    res.writeHead(200, { 'x-passed-through': '1' }).end('next');
  },
): Promise<CallResult & { passedThrough: boolean }> {
  let passedThrough = false;
  const result = await call(async (req, res) => {
    await hook(req, res, async () => {
      passedThrough = true;
      await nextHandler(req, res);
    });
  }, input);
  return { ...result, passedThrough };
}

export function setCookies(headers: Record<string, string | string[] | undefined>): string[] {
  const value = headers['set-cookie'];
  return Array.isArray(value) ? value : value === undefined ? [] : [value];
}

/** The `name=value` of a Set-Cookie header, for sending it back. */
export function cookiePair(setCookie: string): string {
  return setCookie.split(';')[0] ?? '';
}
