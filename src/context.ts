/**
 * Structural types for the dsh (0.2.3+) services this plugin consumes. The
 * plugin has zero runtime dependencies, so these interfaces describe only the
 * members it calls; the `inject` list in src/index.ts guarantees they exist.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';

/** Request headers in either the Fetch or the node:http representation. */
export type HeadersLike =
  | Headers
  | Readonly<Record<string, string | readonly string[] | undefined>>;

export type RouteHandler = (req: IncomingMessage, res: ServerResponse) => void | Promise<void>;

export type WebAuthPolicy = 'anonymous' | 'required' | 'deny';

export interface WebAuthRequest {
  headers: HeadersLike;
  method?: string | undefined;
  url: URL;
  transport: 'http' | 'upgrade';
  signal?: AbortSignal | undefined;
  socket?: { readonly destroyed: boolean } | undefined;
}

export type WebAdmission =
  | { kind: 'allow'; peer?: unknown }
  | { kind: 'deny'; status: 401 | 403 | 503 };

export type PeerAdmission = { peer: unknown } | { rejection: 401 | 503 };

export interface WebServerService {
  register(route: {
    kind: 'exact' | 'prefix';
    path: string;
    handler: RouteHandler;
    auth?: WebAuthPolicy;
  }): () => void;
}

/** The provider shape `connection.authentication.register` accepts. */
export interface AuthenticationProvider {
  /** Synchronously return a live Peer for this request, or undefined to let the next provider try. */
  authenticate(request: { headers: HeadersLike }): unknown;
}

export interface AuthenticationRequest {
  headers: HeadersLike;
  method?: string | undefined;
  url?: string | undefined;
  signal?: AbortSignal | undefined;
  socket?: { readonly destroyed: boolean } | undefined;
}

/** The members of dsh's `PeerScope` this plugin uses. */
export interface PeerScope {
  /** Aborted once dsh disposes the Peer. */
  readonly signal: AbortSignal;
  dispose(): Promise<void>;
}

export interface ConnectionService {
  /** A new Peer, disposed with the Context that read `ctx.connection` (the plugin's). */
  createPeer(options: { principal: { kind: 'owner' } }): PeerScope;
  authentication: {
    register(provider: AuthenticationProvider): () => Promise<void>;
    authenticate(request: AuthenticationRequest): PeerAdmission;
  };
}

export interface CredentialRecord {
  kind: string;
  payload: unknown;
}

export interface CredentialStore {
  modifyRecord(
    key: string,
    mutate: (current: CredentialRecord | undefined) => Promise<CredentialRecord | undefined>,
  ): Promise<CredentialRecord | undefined>;
}

export interface Logger {
  info(...args: unknown[]): void;
  warn(...args: unknown[]): void;
  error(...args: unknown[]): void;
}

export type WebRequestHook = (
  req: IncomingMessage,
  res: ServerResponse,
  next: () => Promise<void>,
) => Promise<void>;

export interface PluginContext {
  connection: ConnectionService;
  webServer: WebServerService;
  credentials: CredentialStore;
  logger?: Logger | undefined;
  effect(callback: () => void | (() => void | Promise<void>), label?: string): unknown;
  on(event: 'webserver/request', listener: WebRequestHook): () => void;
  bail(
    source: WebServerService,
    event: 'webserver/authorize',
    request: WebAuthRequest,
    policy: WebAuthPolicy,
  ): WebAdmission | undefined;
}
