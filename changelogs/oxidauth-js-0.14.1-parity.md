oxidauth-js 0.14.1 Rust-client parity
    - aligns the client with oxidauth 0.14.1: strict auth-time vs lenient session JWT verification, refresh preflight keyset, host URL normalization, auto-refresh lead guard, withRefreshBuffer/withKeysetMaxAge builders, clearState, StateKey
    - adds raw parity methods: requestRaw, public get/post/put/delete, registerRaw, exchangeRefreshToken, forgotPasswordRaw, updatePasswordRaw, oauth2RedirectRaw
    - adds Resource and ClientErrorKind exports; every OxidAuthError carries kind/reason/resource/method mirroring the Rust ClientErrorKind taxonomy
    - adds a documented, test-pinned return-shape contract for porting from the Rust client (README "Porting from the Rust client", test/compat.test.js)
