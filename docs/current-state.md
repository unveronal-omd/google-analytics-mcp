# Current State

## Goal
Remote GA4 MCP server where each user signs in with their own Google account
(any email: Workspace, client domains, Gmail) and GA4 calls run with that
user's token, so each user sees only the properties their account can access.

## Deployment
- GCP project `ga4-mcp-server-509310`, Cloud Run service `ga4-mcp-server`
  (europe-west3), endpoint `/mcp`, port 8080.
- Image: `europe-west3-docker.pkg.dev/ga4-mcp-server-509310/ga4-mcp/ga4-mcp-server`
- Runtime service account `ga4-mcp@...` (no project roles; GA4 access only via
  GA4 property grants). CI/deploy account: `ga4-mcp-builder`.
- Cloud Run ingress `all`, invoker IAM disabled; auth is done in the app.

## Status (2026-11-25)
| Area | State |
|---|---|
| Auth0 JWT validation on `/mcp` (JWKS, issuer, audience, `use:mcp` scope) | Done (`analytics_mcp/server.py`) |
| Discovery: protected-resource metadata names this server; `/.well-known/oauth-authorization-server` | Done |
| GA4 calls with the user's Google token | **Working** (2026-11-25). `get_account_summaries` returns the signed-in user's own properties. Second-user test passed (2026-11-25): each user sees only their own properties. |
| Google connect step inside the connector sign-in | **Working** (2026-11-25): revision `ga4-mcp-server-00010-zbq` (commit `2c6a4ee`, merged into `main`). Reconnecting in Claude runs Google sign-in and the Analytics permission screen, with no link to paste. |
| GA4 clients per call | Done (tools call `create_*_client()` each time) |
| Config via env vars | Deployed |

Rollback (route traffic to an earlier revision):
- `ga4-mcp-server-00010-zbq`: tokens in the shared `google-oauth2` connection.
- `ga4-mcp-server-00009-49c`: automatic connect step, without the Google login hint.
- `ga4-mcp-server-00008-6qq`: manual `/connect` link only.
- `ga4-mcp-server-00006-x5z`: shared service-account version.
`gcloud run services update-traffic ga4-mcp-server --region europe-west3 --project ga4-mcp-server-509310 --to-revisions <revision>=100`
Build: the trigger `ga4-mcp-build` (manual, europe-west3) tags `:latest`; deploy by digest.
Branch `per-user-google-auth` was fast-forwarded into `main` after the live test and then deleted (2026-11-25). Builds use `main`.

## Per-user code (2026-11-25)
- `analytics_mcp/token_vault.py`: exchanges the user's Auth0 token for a Google
  token through Token Vault and caches it per user (`sub`) until 2 min before expiry.
  If the user has no stored Google token or it lacks `analytics.readonly`, it raises
  `GoogleTokenError` with a message that links to `/connect`. Logs Auth0 error codes, never tokens.
- `analytics_mcp/coordinator.py`: an HTTP tool call reads the verified Auth0 token from
  that call's own request (`app.request_context.request.scope["user"]`), exchanges it,
  and runs the tool with the user's credentials. There is no service-account fallback.
  stdio calls are unchanged (ADC).
- `analytics_mcp/tools/client.py`: a contextvar holds the per-call user credentials;
  `asyncio.to_thread` in the tools copies it into the worker thread.
- `analytics_mcp/server.py`: OAuth discovery (see "Connect step built into sign-in").
  Auth0 domain, audience and public URL come from env vars (defaulting to the current
  values). Analytics access is requested only in the connect step, so the shared Google
  connection's default scopes stay unchanged.
- Tests: `tests/token_vault_test.py`, `tests/coordinator_test.py`, `tests/connect_test.py`,
  `tests/server_test.py` (25 tests pass locally).
- Not done: `prompt=select_account`. Auth0 doesn't forward `prompt` to Google
  as-is; it would need `upstream_params` on the shared connection, which would also
  affect GSC and DV360. Users switch accounts by signing out of Google instead.

### Connect step (added 2026-11-25)
The live test of revision `00007` showed that signing in does **not** fill Token Vault. Auth0
returned `federated_connection_refresh_token_not_found` ("Use the connect account flow").
Also, claude.ai goes straight to Auth0 (from the protected-resource metadata) and never calls
our `/authorize` proxy, so `connection_scope` is never sent at sign-in.

Fix: `analytics_mcp/connect.py` adds a one-time browser flow at `/connect` (Auth0 Connected
Accounts via the My Account API):
1. `/connect`: Auth0 login (GA4 MCP app, Google connection, PKCE) for a My Account API token
   (audience `https://<domain>/me/`, scope `create:me:connected_accounts`).
2. `/connect/callback`: code exchange, then `POST /me/v1/connected-accounts/connect` with
   scopes `openid profile analytics.readonly`; redirect to `connect_uri?ticket=…`.
3. `/connect/complete`: `POST /me/v1/connected-accounts/complete`. Also accepts
   `connect_code` in the URL fragment, because the docs are unclear whether it arrives in
   the query or the fragment.
Flow state is kept in a signed, HttpOnly, 10-minute cookie (key = connect client secret).
The tool error for "not connected" now includes the `/connect` link.

### Connect step built into sign-in (working, 2026-11-25)
Goal: connecting or reconnecting the connector in Claude runs the connect step automatically,
with no link to paste.
- The protected-resource metadata now names **this server** as the authorization server.
  `/.well-known/oauth-authorization-server` advertises our `/authorize`, but Auth0's token
  and registration endpoints, so Auth0 still issues all tokens.
- `/authorize` (`connect.authorize`) saves the client's request in the signed cookie and
  runs the connect flow. After `/connect/complete` it redirects to Auth0 `/authorize` with
  the saved request (plus `connection=google-oauth2`). The user already has an Auth0 session,
  so this completes without another prompt and returns to Claude.
- claude.ai uses the GA4 MCP app's client ID (the same app as `/connect`), so no Auth0 change
  is needed. `/connect` still works by hand.
- claude.ai accepts an issuer (our server) that differs from the token issuer (Auth0); confirmed live.
- The user sees Google twice: once to sign in to Auth0 (for the My Account token), once for the
  Analytics permission. The email from the first sign-in is passed as `login_hint`
  (`authorization_params`), so Google skips the second account chooser.

Auth0 setup for the connect step: activate the My Account API; grant GA4 MCP user access
with `create:me:connected_accounts`; add `/connect/callback` and `/connect/complete` to the
GA4 MCP app's Allowed Callback URLs.

### Cloud Run configuration needed
| Variable | Value |
|---|---|
| `AUTH0_DOMAIN` | `dev-qcfguwv7uyogdyng.us.auth0.com` (default) |
| `MCP_AUDIENCE` | `https://ga4-mcp-server-180590969315.europe-west3.run.app/mcp/` (default) |
| `AUTH0_TOKEN_VAULT_CLIENT_ID` | `CmEQgg8fhTytLvw56fhdNRt0wOamKBc7` |
| `AUTH0_TOKEN_VAULT_CLIENT_SECRET` | Secret Manager `auth0-token-vault-client-secret:1` (readable by `ga4-mcp@`) |
| `AUTH0_GOOGLE_CONNECTION` | optional, default `google-oauth2` (login connection) |
| `AUTH0_GOOGLE_VAULT_CONNECTION` | `google-ga4-vault` (stores Google tokens; default `google-oauth2`) |
| `AUTH0_CONNECT_CLIENT_ID` | `UF6jaGkJtf1QANzHau8bdG2pyrWgEiZh` (GA4 MCP Regular Web App) |
| `AUTH0_CONNECT_CLIENT_SECRET` | Secret Manager `auth0-ga4-mcp-client-secret:1` |
| `PUBLIC_BASE_URL` | optional, default `https://ga4-mcp-server-180590969315.europe-west3.run.app` |

## Decisions
- **Auth0** is the MCP authorization server; users sign in via a Google connection
  using **our own Google OAuth client** (Auth0 dev keys can't request custom scopes).
- Google scope: `https://www.googleapis.com/auth/analytics.readonly`, offline access.
- **Consent screen: External**, because users have different email domains, including Gmail.
  Testing mode first (≤100 test users, ~7-day sessions); verification needed for production.
- **Token Vault** (preferred) to get the user's Google token; Management API
  (`identities[].access_token`, self-managed refresh) only as fallback.
- **No service-account fallback** over HTTP: no user token means an error. stdio (local) keeps ADC.
- Google connection is the **only** enabled connection for the MCP app.
- Add `prompt=select_account` so users with several Google accounts can pick one.

## Findings
- Token Vault is active on our tenant (2026-11-25).
- Two initial test users identified (added in the GCP consent screen, not listed here).
- Token Vault exchange (per Auth0 docs): `POST https://<domain>/oauth/token` with
  `grant_type=urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token`,
  `subject_token=<Auth0 access token>`,
  `subject_token_type=urn:ietf:params:oauth:token-type:access_token`,
  `requested_token_type=http://auth0.com/oauth/token-type/federated-connection-access-token`,
  `connection=google-oauth2`, authenticated as a **Custom API Client** linked to the MCP API.
  The response is a Google `access_token` and `expires_in`; it has no refresh token.
- Caveat: the docs say Google tokens are stored in the vault through the **Connected
  Accounts** flow (My Account API, MRRT), not through a plain Google login. If that holds,
  users need a one-time "connect Google" step after sign-in, and the exchange returns
  401 until they do it.

- Shared setup (checked 2026-11-25): the Auth0 tenant, its `google-oauth2` connection
  (our own Google client, purpose "Authentication" only) and the Google consent screen
  (External, Testing, 0 test users) are shared with the GSC MCP and DV360 MCP apps.
- GSC MCP and DV360 MCP use Auth0 only to gate access; their Google API calls run as one
  shared identity (a service account or an `authorized_user` file). Neither has a per-user
  pattern to reuse, so GA4 is the first per-user server.
- Consequence: in Testing mode, any user whose sign-in requests `analytics.readonly`
  (a sensitive scope) must be a listed test user.

## Setup progress (2026-11-25)
- [x] Auth0 Google connection: purpose "Authentication and Connected Accounts for Token Vault", Offline Access on.
- [x] Google consent screen: 2 test users added; `analytics.readonly` added under Data Access.
- [x] Google OAuth client redirect URI `https://dev-qcfguwv7uyogdyng.us.auth0.com/login/callback` confirmed.
- [x] Custom API Client "GA4 MCP Token Vault" created for GA4 MCP API
      (client ID `CmEQgg8fhTytLvw56fhdNRt0wOamKBc7`; secret not stored in the repo).
- [x] `google-oauth2` connection enabled for the Custom API Client.
- [x] GA4 MCP app (Regular Web Application): only `google-oauth2` enabled; Username-Password off.
- [x] GSC MCP still works in claude.ai after the connection change, including a fresh
      reconnect and sign-in (2026-11-25).

## Separate GA4 token connection (working, 2026-11-30)
GA4 and Google Ads stored their Google tokens in the shared `google-oauth2` connection.
GA4 now gets its own connection, following the DV360 pattern (`google-dv360-vault`):
- Login stays on `google-oauth2` (`AUTH0_GOOGLE_CONNECTION`).
- Tokens are stored in `google-ga4-vault` (`con_b6B4uJDXFTsgzeZh`; authentication off,
  Connected Accounts on, offline access, its own Google OAuth client `GA4 MCP Token Vault`
  `180590969315-uko1rb1b…`). It is enabled for
  GA4 MCP and GA4 MCP Token Vault. Used by the connected-account step and the Token Vault
  exchange (`AUTH0_GOOGLE_VAULT_CONNECTION`).
- [x] Code split and tests; connection created and enabled (via Management API).
- [x] Own Google OAuth client set on `google-ga4-vault` (the shared `GA4 MCP Auth0` client
      already had Google's maximum of 2 secrets, and existing secrets can't be viewed).
- [x] Deployed `ga4-mcp-server-00011-4kf` (commit `aa2da6d`) with
      `AUTH0_GOOGLE_VAULT_CONNECTION=google-ga4-vault`. Verified: reconnect stores the account
      in `google-ga4-vault` and the Token Vault exchange uses it (Auth0 logs).
- [x] `google-oauth2` disabled for GA4 MCP Token Vault (as for DV360). Re-enable it before
      rolling back to `00010-zbq`.
- Every GA4 user must reconnect once after the switch.

## Open questions
- Answered: a normal Google login does not fill the vault; the Connected Accounts flow is
  required (now part of sign-in).

## Plan

### Phase 1: Google Cloud (manual, console)
1. Configure the OAuth consent screen as External, Testing mode; add the `analytics.readonly` scope; add test users.
2. Create an OAuth client (Web application) with the Auth0 callback URL
   `https://<auth0-domain>/login/callback` as an authorized redirect URI.
3. Make sure the Analytics Admin and Data APIs are enabled in the project.

### Phase 2: Auth0 (manual, dashboard)
1. Google connection: use our client ID/secret, add the `analytics.readonly` scope, enable offline access, enable Token Vault.
2. Enable only the Google connection for the MCP application.
3. Create or confirm a confidential client for the server to perform the token exchange; store its secret in Secret Manager.
4. Confirm the API (audience = MCP URL) and the `use:mcp` permission are still in place.

### Phase 3: Code
1. `tools/client.py`: per-request credentials. HTTP uses `google.oauth2.credentials.Credentials(token=...)`
   from the current user's Google token; stdio keeps `google.auth.default()`.
2. `coordinator.py` `call_mcp_tool`: take the verified Auth0 token from the MCP
   request context (per request, not a contextvar captured at session start),
   exchange it via Token Vault, and expose the credentials to `client.py`.
3. In-memory Google token cache keyed by Auth0 `sub` until shortly before expiry;
   a clear "re-authenticate" error if the exchange fails.
4. Config from env vars: `AUTH0_DOMAIN`, `MCP_AUDIENCE`, `AUTH0_CLIENT_ID`; `AUTH0_CLIENT_SECRET` from Secret Manager.
5. Pass `prompt=select_account` through the `/authorize` proxy.
6. Unit tests: credential selection (stdio vs HTTP), cache expiry, missing token.

### Phase 4: Deploy
1. Add env vars and the secret reference to Cloud Run; grant the runtime service account `secretAccessor` on that secret.
2. Build and deploy a new revision.

### Phase 5: Verify
1. No token / invalid token → 401.
2. Done (2026-11-25): two users with different Google accounts each see only their own properties in `get_account_summaries`.
3. A token older than 1h still works (Token Vault refresh).
4. stdio mode still works locally with ADC.

### Phase 6: Cleanup (optional)
Remove the `ga4-mcp` service account's GA4 property grants once per-user access is verified.
