# OxidAuth JavaScript Client (oxidauth-js)

JavaScript client for the Oxidauth API, aligned with oxidauth **0.14.1**.

## Install

```bash
npm install @oxidauth/oxidauth-js
```

## Usage

```js
import { OxidAuthClient } from '@oxidauth/oxidauth-js'

const client = new OxidAuthClient('https://auth.example.com')

const usernamePassword = client.buildUsernamePassword(clientKey)
const jwt = await usernamePassword.authenticate('ada', 'secret')

const validJwt = await client.fetchValidJWT()
const canRead = await client.can('oxidauth:users:read')
```

### Options

```js
new OxidAuthClient(host, {
    keyset_max_age_secs: 300,   // default 300 (Rust's DEFAULT_KEYSET_MAX_AGE); public_keys_ttl_secs is a legacy alias
    refresh_buffer_secs: 15,    // default 15
    auto_refresh: true,         // default true; arms a timer at exp - refresh buffer
    storage: customStorage,     // defaults to browser LocalStorage
})
```

### Session behavior

- Verifies JWTs against `GET /api/v1/public_keys` (RS256 only).
- Auth-time verification (`authenticate`, `validateTOTP`, session install) is
  strict: raw PEM keys only, mirroring the Rust client's `verify_auth_jwt`.
  Session/refresh/recover verification is lenient: raw PEM then base64 PEM,
  mirroring `verify_session_jwt`.
- Caches `GET /api/v1/public_keys` for `keyset_max_age_secs` (default 300,
  matching Rust's `DEFAULT_KEYSET_MAX_AGE`). On a verification rejection the
  keyset is re-fetched once and the token re-verified — a cached keyset that
  predates a rotation never strands the client (Rust issue #115) — and the
  fresh keyset is cached even when the token still fails. `refresh()` always
  fetches a fresh keyset before the exchange, so a keyset transport failure
  never spends the single-use refresh token.
- Verifies the JWT on auth/refresh/recover; subsequent requests only check `exp`
  against `refresh_buffer_secs`, matching the Rust client's `check_auth_state`.
  On verification failure, `validateToken` refreshes unconditionally (matching
  Rust's `recover_jwt`), so a missing refresh token surfaces
  `can't refresh -- no refresh token found`.
- Rotates the session when the token is within `refresh_buffer_secs` of `exp`.
  Concurrent refresh calls are serialized and issue exactly one exchange.
- Rejects credential tokens (`typ: oxidauth+credential` /
  `aud: oxidauth:credential`) as session tokens.
- Persists to `OXIDAUTH_JWT`, `OXIDAUTH_REFRESH_TOKEN`, and `OXIDAUTH_PUBLIC_KEYS`.
  A legacy `OXIDAUTH_TOKEN` value is migrated to `OXIDAUTH_JWT` on first
  read.
- `logout()` / `clearToken()` clears the session, keyset cache, and auto-refresh
  timer.

## Auth surface

- `authenticate(clientKey, username, password)` → raw JWT
- `authenticateWithCredential(clientKey, credential)` → raw JWT (machine
  credential sign-in, #125; posts `{ client_key, params: { credential } }`)
- `register(clientKey, params)` → `RegisterRes` payload (no session install)
- `validateTOTP(clientKey, code)` → raw JWT
- `adoptRefreshToken(refreshToken)` → raw JWT
- `forgotPassword(clientKey, username)` / `forgotPassword({ client_key, username })` → full response envelope (auth-aware; body `{ client_key, username }` — tenant-scoped identity since 0.14.x, never a bare `user_id`; the failure path is a payloadless success)
- `updatePassword({ code, username, client_key, password, password_conf })`
- `oauth2Redirect(clientKey, email?)` → redirect URL
- `refresh()` / `exchangeToken()` → raw JWT
- `fetchValidJWT()` / `getJwt()` → raw JWT
- `fetchValidToken()` / `getJwtDecoded()` → verified claims
- `can(permission)` / `checkPermission(permission)` → boolean
- `logout()` / `clearToken()` / `clearState()`

Legacy builders remain: `buildUsernamePassword(clientKey)` and
`buildOAuth2()`.

## Raw parity surface

Additive methods that mirror the Rust client's request plumbing:

- `requestRaw(method, path, body, { auth })` → the full response envelope
  (`request` also returns the envelope, matching the Rust client)
- `get(path, query, options)`, `post(path, body, options)`,
  `put(path, body, options)`, `delete(path, body, options)` → the full
  response envelope
- `exchangeRefreshToken({ refresh_token })` → payload only, no session install
- `registerRaw({ client_key, params })` → payload only, no session install
  (same as `register`)
- `forgotPasswordRaw(paramsOrClientKey, username?)` (alias of `forgotPassword`),
  `updatePasswordRaw(params)`, `oauth2RedirectRaw(clientKey, email?)` → the
  full response envelope

A `success: true` envelope with a null/undefined payload raises
`EMPTY_PAYLOAD` naming the `resource` and `method`, mirroring the Rust
client's `ClientErrorKind::EmptyPayload`. `Resource` is exported with the
Rust display strings (`user`, `user_authority`, `role_role_grant`, …).

Every `OxidAuthError` also carries the Rust error taxonomy: `kind` is one of
the exported `ClientErrorKind` variant names (`NoJwtFound`, `AuthError`,
`RefreshError`, `EmptyPayload`, `APIResponseError`, `UrlParseError`, `Other`)
and `reason` mirrors the Rust `Other(reason)` string at the equivalent raise
site. The JS `type` remains the primary discriminator; `kind`/`reason` are
additive. `AuthError` and `RefreshError` are exported for completeness —
the Rust client never raises them in production code.

## Host normalization

The constructor parses `host` with `new URL()` and keeps only the origin,
matching the Rust client's `Url::join("/api/v1")` (which discards the path).
An unparseable host or a non-base URL (opaque origin, e.g. `mailto:`) raises
`INVALID_HOST`.

## Configuration

- `withRefreshBuffer(secs)` / `withKeysetMaxAge(secs)` builder methods return
  the client for chaining.
- Auto-refresh arms a timer at `exp - refresh_buffer_secs`; a non-positive
  lead does not arm a timer — a caller-driven rotation handles it.
- `StateKey` (`Jwt`, `RefreshToken`, `PublicKeys`) names the session storage
  keys, mirroring the Rust wasm client.

## Object parameters

Single-value wrappers (`can`, `findUserById`, `updateUser`, `fetchSetting`,
`findPublicKeyById`, `findInvitation`, …) accept either a primitive or a
Rust-shaped object (`{ user_id }`, `{ key }`, `{ permission }`, …).

## Porting from the Rust client

Return shapes mirror `oxidauth-rs` 0.14.1, with one deliberate superset:

| Rust | JS | Return |
|---|---|---|
| `get_jwt() -> String` | `getJwt()` / `fetchValidJWT()` | raw JWT string |
| `get_jwt_decoded() -> Jwt` | `getJwtDecoded()` / `fetchValidToken()` | verified claims object |
| `authenticate(...) -> bool` | `authenticate(...)` | raw JWT — truthy on success, so `if await client.authenticate(…)` ports unchanged |
| `authenticate_with_credential(...) -> bool` | `authenticateWithCredential(...)` | raw JWT (same superset rule) |
| `validate_totp` / `adopt_refresh_token` / `refresh` `-> bool` | same names (camelCase) | raw JWT (same superset rule) |
| `logout()` | `logout()` / `clearToken()` / `clearState()` | `undefined` |
| `can(...) -> CanRes` | `can()` / `checkPermission()` | wire boolean (the api serves `Response<bool>`) |
| entity wrappers `-> Res` | same names | payload object |
| `register() -> RegisterRes` | `register()` / `registerRaw()` | payload, no session install |
| `exchange_refresh_token() -> ExchangeRefreshTokenRes` | `exchangeRefreshToken()` | payload, no session install |
| `username_password_forgot_password() -> Response<T>` | `forgotPassword()` / `forgotPasswordRaw()` | full envelope — exact match (body `{ client_key, username }`) |
| `username_password_update_password() -> Response<T>` | `updatePasswordRaw()` | full envelope — exact match |
| `oauth2_redirect() -> Response<T>` | `oauth2RedirectRaw()` | full envelope — exact match |
| `request(...) -> Res` | `request()` / `requestRaw()` | full envelope |
| `get`/`post`/`put`/`delete` | same names | full envelope |
| `list_all_*` | same names | payload; params ignored (Rust drops GET payload) — except `list_all_invitations`, where the api reads `Query<Pagination>` and JS serializes `page`/`per_page`/`filters` into the query string |
| `ClientError { kind, source }` | `OxidAuthError` `.kind` `.reason` `.resource` `.method` `.cause` | Rust `ClientErrorKind` names |

The bool-vs-JWT divergence on session transitions is intentional: the JWT is
truthy, so Rust's success checks port unchanged, and the token is the strictly
more useful return. `test/compat.test.js` pins these shapes against drift.
Error arrays join with `, `, matching Rust's `handle_response`.

## Entity wrappers

All routes from the oxidauth 0.14.1 client are exposed in camelCase:

- users, user roles, user permissions, user authorities
- credentials (`mintCredential`, `revokeCredential`, #125)
- authorities
- roles, role permission grants, role role grants
- permissions
- invitations (`listAllInvitations` — paginated — plus create/find/delete/accept)
- settings
- public keys
- meta (`healthcheck`, `livecheck`)

List wrappers (`listAllUsers`, `listAllAuthorities`, `listAllRoles`,
`listAllPermissions`) ignore params, matching Rust's GET payload drop;
`listAllInvitations` is the exception — its handler reads query pagination, so
`{ page, per_page, filters }` ride the query string.

Generic escape hatch: `request(method, path, body, { auth })` where `path` is
relative to `/api/v1`; `request`, `requestRaw`, and the public
`get`/`post`/`put`/`delete` verbs return the full envelope.

## Tests

```bash
npm test
```
