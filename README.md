# @louisremi/dsh-github-login

Sign in to [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)
`dsh web` with a **"Login with GitHub"** button backed by a **GitHub App**
(OAuth 2.0 + PKCE `S256`) for an allowlisted set of GitHub users, alongside
dsh's native launch-token / QR / device-pairing login and
[`@louisremi/dsh-oidc-login`](https://github.com/louisremi/dsh-oidc-login).
- **Zero repository permissions, no installation, no private key.** The GitHub
  App only needs its `Client ID` and a `Client Secret`. The user OAuth access
  token is used once to call `GET /user`, then revoked at GitHub
  (`DELETE /applications/{client_id}/token`).
- **Static, immutable allowlist.** Allowed GitHub logins come from
  `DSH_GITHUB_AUTH_ALLOWED_USERS` (case-insensitive), can be pinned to the
  account's numeric id, and are re-checked on every request.
- **Native sign-in stays intact.** Unauthenticated requests to `/` on
  `DSH_GITHUB_AUTH_PUBLIC_URL` receive a clean `401` sign-in page with a
  **"Login with GitHub"** button and a fallback link to `/?login=native`.
  Launch-token links (`/?token=`), QR invitations (`/?login=qr`), and loopback
  healthchecks pass straight through to dsh.
- **Inert until configured.** Without `DSH_GITHUB_AUTH_CLIENT_ID`, the plugin
  only registers `/auth/github/status` (`{ "enabled": false }`). Any invalid
  configuration (e.g. an empty allowlist or conflicting secrets) **fails
  closed**.
- Zero runtime dependencies (`fetch` + `node:crypto`). Requires dsh ≥
  `0.2.3-alpha.2`.

## Creating the GitHub App

1. Open **GitHub → Settings → Developer settings → GitHub Apps → New GitHub
   App** (or your organization's Developer settings).
2. Set:
   - **GitHub App name**: anything unique (e.g. `my-dsh-login`).
   - **Homepage URL**: your `DSH_GITHUB_AUTH_PUBLIC_URL` (e.g.
     `https://dsh.example.com`).
   - **Callback URL**: `<DSH_GITHUB_AUTH_PUBLIC_URL>/auth/github/callback`
     (for example `https://dsh.example.com/auth/github/callback`).
   - **Webhook**: uncheck **Active** (no webhook is used).
   - **Permissions**: leave **all** Repository, Organization, and Account
     permissions at **No access**.
3. Create the app. Do **not** generate a private key and do **not** install the
   app on any account or repository.
4. Copy the **Client ID** and click **Generate a new client secret** to obtain
   the **Client Secret**.

## Configuration

Environment variables (or the matching camelCase keys in the plugin's Cordis
config: `clientId`, `clientSecretFile`, `publicUrl`, `allowedUsers`,
`sessionDays`, `webUrl`, `apiUrl`):

| Variable                             | Required | Meaning                                                                                                                                                                         |
| ------------------------------------ | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DSH_GITHUB_AUTH_CLIENT_ID`          | yes      | GitHub App Client ID. Empty or unset leaves the plugin inert.                                                                                                                   |
| `DSH_GITHUB_AUTH_CLIENT_SECRET_FILE` | yes¹     | Path to a file holding the GitHub App Client Secret (recommended, e.g. a Docker secret).                                                                                        |
| `DSH_GITHUB_AUTH_CLIENT_SECRET`      | yes¹     | Inline fallback for the Client Secret. Always deleted from `process.env` at startup so agent subprocesses never inherit it (kept in memory, so a config reload still finds it). |
| `DSH_GITHUB_AUTH_PUBLIC_URL`         | yes      | External origin as browsers see dsh, e.g. `https://dsh.example.com` (no path, query, fragment, or trailing slash). Callback URL is `<this>/auth/github/callback`.               |
| `DSH_GITHUB_AUTH_ALLOWED_USERS`      | yes      | Comma- or whitespace-separated GitHub usernames allowed to sign in (case-insensitive), each best written `login:id` (see below). Empty fails closed.                            |
| `DSH_GITHUB_AUTH_SESSION_DAYS`       | no       | Session lifetime in whole days (`1`–`365`, default `7`).                                                                                                                        |
| `DSH_GITHUB_AUTH_WEB_URL`            | no       | GitHub web base URL (default `https://github.com`). Must use `https:` except on loopback (`127.0.0.1`, `localhost`, `[::1]`) for offline tests.                                 |
| `DSH_GITHUB_AUTH_API_URL`            | no       | GitHub REST API base URL (default `https://api.github.com`). Must use `https:` except on loopback for offline tests.                                                            |

### Pin each login to its GitHub account id

A GitHub username can be renamed, and someone else can then register the freed
name. Write each allowlist entry as `login:id`, where `id` is the account's
numeric GitHub id: a pinned entry only admits that account, at sign-in and on
every later request. Unpinned entries still work, but the plugin warns about
them at startup. To find an id, sign in once (the log line reads
`octocat (id 583231) signed in; pin this account with octocat:583231`) or open
`https://api.github.com/users/<login>`.

¹ Configure **either** `DSH_GITHUB_AUTH_CLIENT_SECRET_FILE` **or**
`DSH_GITHUB_AUTH_CLIENT_SECRET`, not both. Setting both non-empty values fails
closed.

### Docker secrets example

```yaml
services:
  dsh:
    environment:
      DSH_GITHUB_AUTH_CLIENT_ID: Iv23li...
      DSH_GITHUB_AUTH_CLIENT_SECRET_FILE: /run/secrets/dsh_github_client_secret
      DSH_GITHUB_AUTH_PUBLIC_URL: https://dsh.example.com
      DSH_GITHUB_AUTH_ALLOWED_USERS: alice:1001,bob:1002
    secrets:
      - dsh_github_client_secret
```

## Reverse proxy & `--trusted-host`

dsh enforces a Host/Origin trust fence (`webserver/authorize`) on every route.
When running `dsh web` behind a TLS reverse proxy (Caddy, Nginx, Traefik,
Cloudflare Tunnel, etc.):
1. Pass `--trusted-host <hostname>` (or `--trusted-host <hostname:port>` if
   using a non-default port) to `dsh web`, matching the host of
   `DSH_GITHUB_AUTH_PUBLIC_URL`.
2. Preserve the `Host` header from the client (`proxy_set_header Host $host;`
   in Nginx; Caddy does this automatically).
3. Terminate TLS at the reverse proxy and set `DSH_GITHUB_AUTH_PUBLIC_URL` to
   the `https://...` origin so session and OAuth state cookies receive the
   `__Host-` prefix and `Secure` attribute.
4. Keep container healthchecks pointing at loopback (`http://127.0.0.1:<port>/`);
   non-`publicUrl` hosts bypass the GitHub login hook and return dsh's native
   `401`.

## Routes

| Route                       | Behaviour                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /` (hook)              | On `DSH_GITHUB_AUTH_PUBLIC_URL`, when unauthenticated and without `?token=`, `?login=qr`, or `?login=native`, enforces `webserver/authorize` and renders a `401` sign-in page with **"Login with GitHub"** and a fallback link to `/?login=native`. Authenticated requests pass through to dsh's `index.html`.                                                                                                                                                                                                                                                                                                                                             |
| `GET /auth/github/login`    | Verifies `Host` matches `DSH_GITHUB_AUTH_PUBLIC_URL`, creates a PKCE verifier + `state` and keeps them in an HMAC-signed `HttpOnly; SameSite=Lax` state cookie (`__Host-dsh-github-state` with `Path=/; Secure` on `https:`, `dsh-github-state` with `Path=/auth/github` on `http:`; 10-minute TTL; no server-side table, so nobody can evict another browser's login), and `302`s to GitHub's authorize endpoint.                                                                                                                                                                                                                                         |
| `GET /auth/github/callback` | Verifies `Host`, the state cookie's signature and age, and a constant-time `state` match against it; exchanges the code with PKCE `code_verifier`, fetches `GET /user`, revokes the GitHub access token (a failed revocation is logged; the token then lasts until it expires), checks the login (and its pinned id) against `DSH_GITHUB_AUTH_ALLOWED_USERS`, and on success sets the session cookie and answers a small same-origin page that refreshes to `/` (a `303` would carry GitHub's cross-site navigation on to `/`, which dsh's request fence refuses). Refusals clear the state cookie and return `403` with retry and `/?login=native` links. |
| `POST /auth/github/logout`  | Verifies `Host`, revokes this session cookie in memory until its expiry and disposes its dsh Peer (ending live connections), clears `[__Host-]dsh-github-*` plus dsh's `dsh-auth-*` and `dsh-remote-*` cookies in this browser, and `303`s to `/`.                                                                                                                                                                                                                                                                                                                                                                                                         |
| `GET /auth/github/status`   | Always registered (anonymous, works on both loopback and `DSH_GITHUB_AUTH_PUBLIC_URL`); returns `200` with `{ "enabled": true \| false }` (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`). Used by the Settings UI client half and useful for unattended startup checks.                                                                                                                                                                                                                                                                                                                                                                    |

## Verifying startup

At startup the plugin logs one status line to stdout/stderr (never printing the
client secret):
- **Active:**
  `github-login: enabled (client id Iv23li..., publicUrl https://dsh.example.com, 2 allowed users, all pinned)`
  (or `N unpinned` when any entry in `DSH_GITHUB_AUTH_ALLOWED_USERS` omits its
  `:id`, alongside a startup warning listing those logins).
- **Inert (unconfigured):**
  `github-login: inert (DSH_GITHUB_AUTH_CLIENT_ID is not set); dsh's own sign-in only`
- **Disabled (misconfigured or corrupt signing key):**
  `github-login: disabled, configuration is invalid: <reason>` (or signing key
  load error on stderr).

To verify without a browser, query `/auth/github/status` directly on loopback
(inside the container, no `Host` header needed) or through the public URL:

```bash
curl -sS http://127.0.0.1:3080/auth/github/status
# {"enabled":true}   -> plugin loaded and active
# {"enabled":false}  -> plugin loaded, but inert or failed closed (check startup logs)
# 404                -> plugin is not loaded in the active dsh profile
```

## Sessions & revocation

- Cookie `__Host-dsh-github-<base64url(sha256(authority))>` on `https:` origins
  (`HttpOnly; SameSite=Lax; Path=/; Secure`), or
  `dsh-github-<base64url(sha256(authority))>` on `http:` origins.
- Value format: `v1.<base64url JSON { authority, login, id, jti, iat, exp }>.<base64url
  HMAC-SHA256>`.
- The 32-byte signing key is stored in dsh's credential store under
  `github-login/browser-session`. If an existing record is corrupt, the plugin
  fails closed instead of overwriting it.
- **Sign out one browser:** `POST /auth/github/logout` clears the browser's
  cookies, disposes that session's Peer, and revokes the cookie in memory until
  it expires (in-memory revocations do not survive a restart).
- **Revoke one user:** remove their username from
  `DSH_GITHUB_AUTH_ALLOWED_USERS` and restart `dsh web` — every request
  re-checks the allowlist.
- **Revoke all sessions:** delete the `github-login/browser-session` credential
  and restart `dsh web`.

## Sign out in Settings

The plugin ships a classic browser client (`exports["./client"]`) that adds a
**Sign out** row to **Settings → General** submitting a `POST` form to
`/auth/github/logout`. It stays hidden unless `GET /auth/github/status` returns
`{ "enabled": true }`.

## Development

```bash
npm ci
npm run format
npm run lint && npm run check && npm test
npm run test:e2e   # boots `dsh` on PATH with this plugin and a mock GitHub server
```

MIT licensed.
