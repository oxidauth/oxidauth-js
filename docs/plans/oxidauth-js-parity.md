# Plan: oxidauth-js — Rust client parity (0.14.1)

- Issue: none
- Branch: main
- Status: complete (2026-12-22)

## Phases

1. [x] js-keyset — in `oxidauth-js/src/keyset.js` add `options.flexible` to `importPublicKey` and `verifyJwtWithKeys` (default `false`: raw PEM only; `true`: raw PEM then base64 PEM), keep `TOKEN_EXPIRED` / `TOKEN_NOT_VALID` / `IMPORT_SPKI_ERR` shapes; add `oxidauth-js/test/keyset.test.js` covering strict base64 rejection, flexible base64 acceptance, foreign-key rejection, expired token, credential-token rejection.
2. [x] js-errors — in `oxidauth-js/src/errors.js` export `Resource` constants matching Rust `Resource` display strings (`auth`, `authority`, `permission`, `public_key`, `refresh_token`, `role`, `role_permission_grant`, `role_role_grant`, `setting`, `totp`, `user`, `user_authority`, `user_permission_grant`, `user_role`); extend `OxidAuthError` options/fields with `resource` and `method`; add `EMPTY_PAYLOAD` support; export `Resource` from `oxidauth-js/index.js`; add `oxidauth-js/test/errors.test.js`.
3. [x] docs — update `oxidauth-js/README.md` with the parity decisions and new APIs: raw JWT returns kept; `registerRaw`, `forgotPasswordRaw`, `updatePasswordRaw`, `oauth2RedirectRaw`, `exchangeRefreshToken`, `requestRaw`, public `get/put/post/delete`; strict auth vs lenient session verification; refresh preflight keyset; auto-refresh `lead <= 0`; object params; URL normalization; `StateKey` / `clearState`; `withRefreshBuffer` / `withKeysetMaxAge`.
4. [x] js-client-core — in `oxidauth-js/src/client.js` and `oxidauth-js/src/storage.js`: constructor parses `host` with `new URL(host)` and stores `origin` (throw `INVALID_HOST` on parse failure); `_doRefresh` calls `_fetchAndCacheKeyset()` before checking the refresh token and exchanging, then verifies with `_verifySessionJwt`; `_installSession` verifies with `_verifyJwtStrict`; `_verifyToken` / `validateToken` use `_verifySessionJwt`; `_verifyJwtStrict` calls `verifyJwtWithKeys(..., { flexible: false })`; `_verifySessionJwt` calls `{ flexible: true }`; both retry once on non-expiry rejection; `_armAutoRefresh` returns when `delayMs <= 0`; add `withRefreshBuffer(secs)` and `withKeysetMaxAge(secs)` returning `this`; add `clearState()` alias to `clearToken()`; export `StateKey` (`Jwt`, `RefreshToken`, `PublicKeys`) from `storage.js` and `index.js`.
5. [x] js-client-surface — in `oxidauth-js/src/client.js`: add `requestRaw(method, path, body, options)` returning the envelope; keep `request` returning payload; add public `get(path, query, options)`, `put(path, body, options)`, `post(path, body, options)`, `delete(path, body, options)` returning the envelope; `_unwrap(envelope, errorType, meta)` throws `EMPTY_PAYLOAD` with `resource` / `method` when `success: true` and `payload` is null/undefined; add `exchangeRefreshToken(params)` (auth-aware `POST /refresh_tokens`, returns payload, no session install); add `registerRaw(params)` (auth-aware `POST /auth/register`, returns payload, no session install); add `forgotPasswordRaw`, `updatePasswordRaw`, `oauth2RedirectRaw` returning the full envelope; add `normalizeOne(value, key, aliases)` and update single-value wrappers (`can`, find/delete/list-by-id, `fetchSetting`, `findPublicKeyById`, `deletePublicKey`, `findInvitation`, `updateUser`, `updateAuthority`, `updateRole`) to accept primitive or Rust-shaped object; keep existing convenience methods and raw JWT returns.
6. [x] js-tests-core — update `oxidauth-js/test/client.test.js` with tests for strict auth base64 rejection, refresh preflight keyset failure (no refresh token spent), refresh base64 fallback, auto-refresh `lead <= 0` no timer, `requestRaw` envelope, public verbs, empty payload, URL normalization, builder methods, `clearState`; keep existing tests passing.
7. [x] js-tests-surface — update `oxidauth-js/test/surface.test.js` with tests for `exchangeRefreshToken`, `registerRaw`, `forgotPasswordRaw` / `updatePasswordRaw` / `oauth2RedirectRaw`, object-param normalization for `can` and entity wrappers, `StateKey` export; keep existing route/body tests passing.
8. [x] verification — run `node --check` on `oxidauth-js/src/*.js`, `oxidauth-js/index.js`, `oxidauth-js/test/*.js` and `npm test` in `oxidauth-js`; confirm all tests pass and no consumer files changed.

## NOTES

**Task batches (2026-12-22).** Batch A (parallel): phases 1, 2, 3. Batch B: phase 4 (depends 1, 2). Batch C: phase 5 (depends 4). Batch D (parallel): phases 6, 7 (depend 5). Batch E: phase 8 (depends 6, 7). Phases 4 and 5 are sequential because both edit `src/client.js`; phases 1-3 and 6-7 are the concurrent windows.

**Decisions (2026-12-22).** Keep raw JWT returns for `authenticate`, `refresh`, `adoptRefreshToken`, `validateTOTP`; add additive raw parity methods instead of breaking existing convenience methods. `request` keeps payload return for existing wrappers; `requestRaw` and public `get/put/post/delete` return envelopes. Keep 300s keyset default (main Rust client); legacy wasm 120s not adopted. URL normalization uses `new URL(host).origin`, matching Rust `Url::join("/api/v1")` discarding path. Strict auth uses raw PEM only; session/refresh/recover use flexible raw-then-base64. Verification retry only on non-expiry rejection; `TOKEN_EXPIRED` goes to refresh.

**No entity specs (2026-12-22).** The JS SDK repo has no `docs/entities/`; this plan changes client behavior only, so no spec edits.

**Closed — branch and dirty tree (2026-12-22).** The dirty tree on `main` is
intentional per user instruction (2026-12-22): work proceeds without commits.
Commit when the user decides to.

**Resolved — consumer compatibility (2026-12-22).** Surveyed the workspace:
no consumers of `@oxidauth/oxidauth-js` exist (`oxidauth-example` is pure
Rust), so no return-shape break was warranted and no speculative bool
variants were added. The contract is explicit and pinned instead: the README's
"Porting from the Rust client" section maps every Rust signature to its JS
return shape — exact matches everywhere except the session transitions
(`authenticate`/`authenticateWithCredential`/`register`/`validateTOTP`/
`adoptRefreshToken`/`refresh`), which return the raw JWT as a truthy superset
of Rust's `bool`, and `can`, which returns the wire boolean the api actually
serves (`Response<bool>`) rather than Rust's `CanRes`. `test/compat.test.js`
pins these shapes against drift. Reopen if a consumer needs literal `bool`
returns — cheapest path is a per-call option on the session-transition
methods, not new method names.

**Executed inline (2026-12-22).** All 8 phases implemented in the working tree
(no commits, per instruction). `test/client.test.js`'s
`auto refresh rotates the token before expiry` was re-pinned: with the new
`lead <= 0` skip, the old `expiresIn: 1` / buffer `0.5` combination raced the
sub-second clock (delay could be negative → no timer); it now uses
`expiresIn: 2` and polls. Verification: `node --check` on all sources and
`npm test` green.

**Resolved — error taxonomy (2026-12-22).** Full `ClientErrorKind` mirror
landed: every `OxidAuthError` carries `kind` (Rust variant name) and `reason`
(the Rust `Other(reason)` string), driven by a type→kind table in
`src/errors.js` and exported `ClientErrorKind`. Per-site overrides where one
JS type spans several Rust raise sites: `validateTOTP` →
`Other("failed totp validation response")`, `oauth2Redirect` unwrap →
`APIResponseError`, `exchangeRefreshToken` wrapper → `APIResponseError`
(Rust `handle_response`) vs `_doRefresh`'s `Other("")` (Rust hand-rolled
`refresh_session`), keys-envelope failures →
`Other("failed to deserialize public keys")`. `AuthError`/`RefreshError`
exported but never raised — matching Rust, where they exist only in the
enum and Display. `type` stays the primary JS discriminator; `kind`/`reason`
are additive. Verified: `node --check` clean, `npm test` green.
