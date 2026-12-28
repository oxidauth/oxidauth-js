oxidauth-js 0.14.1 client surface
    - adds authenticateWithCredential, mintCredential, and revokeCredential, matching the oxidauth 0.14.1 machine-credential routes (#125)
    - adds listAllInvitations; its handler reads Query<Pagination>, so page/per_page/filters ride the query string
    - changes forgotPassword/forgotPasswordRaw to post the tenant-scoped { client_key, username } body; the { user_id } form the 0.14.x api no longer accepts
    - caches the public key keyset by default for 5 minutes (Rust's DEFAULT_KEYSET_MAX_AGE) and re-fetches it once on a verification rejection before retrying, matching Rust issue #115
