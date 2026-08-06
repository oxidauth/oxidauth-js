While writing the rust version of this client I began to see a lot of little issues and things that were confusing - specifically the ambiguous use of "token" to mean EITHER the JWT or refresh token, but usually the JWT.

Key changes in the refactored version:

Deleted (2 redundant methods):

- fetchValidToken() and fetchValidJWT() were both thin wrappers around validateToken(). Callers just need fetchValidClaims() — it returns the verified claims, so they already have access to .subject, .exp, etc.

Renamed private methods (prefixed with _):

- All internal methods now start with _ so callers can see what's public API vs internal plumbing

Renamed (naming now says exactly what it does):

- validateToken() → fetchValidClaims() — it returns a claims object, not a boolean, and "fetch" signals the auto-refresh behavior
- exchangeToken() → _refreshJwt() — makes it private (only called from fetchValidClaims) and clarifies it refetches the JWT + refresh token
- verifyToken(key) → _verifyJwtWith(key) — private, takes a key parameter
- getToken() → _getJwt() — removes the ambiguity between "token" (JWT) and "refresh token"
- setToken(value) → _setJwt(value)
- getPublicKeys() → _getPublicKeys() (with cache), fetchPublicKeys() → _fetchPublicKeys() (network only)
- clearToken() → clear() — it clears localStorage, mutex, exp_at, and jwt

Renamed error codes to be consistent:

- NO_TOKEN_FOUND_ERR → NO_JWT_FOUND (the "token" was the JWT string)
- TOKEN_NOT_VALID → kept, but now only raised by _verifyJwtWith / fetchValidClaims
  checkPermission stays public and calls _getJwt() directly (not _verifyJwtWith) because it just needs to attach a valid JWT to the Authorization header — it's the caller's responsibility to ensure the JWT is valid.
