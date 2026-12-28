import { ClientErrorKind, OxidAuthError, Resource } from './errors.js'
import {
    JWT_KEY,
    LEGACY_TOKEN_KEY,
    REFRESH_TOKEN_KEY,
    PUBLIC_KEYS_KEY,
    LocalStorage,
} from './storage.js'
import {
    decodePayloadUnverified,
    isCredentialToken,
    needsRefresh,
    verifyJwtWithKeys,
} from './keyset.js'

const DEFAULT_OPTS = {
    // Rust's DEFAULT_KEYSET_MAX_AGE (oxidauth-rs #115): a cached keyset
    // stays trusted for 5 minutes; verification re-fetches once on a
    // rejection, so a rotation never strands a client on stale keys.
    keyset_max_age_secs: 300,
    refresh_buffer_secs: 15,
    auto_refresh: true,
}

function seg(value) {
    return encodeURIComponent(String(value))
}

function buildQuery(params) {
    if (!params) {
        return ''
    }

    const search = new URLSearchParams()

    for (const [key, value] of Object.entries(params)) {
        if (value === undefined || value === null) {
            continue
        }

        if (key === 'filters' && typeof value === 'object') {
            search.set(key, JSON.stringify(value))
        } else {
            search.set(key, String(value))
        }
    }

    const qs = search.toString()

    return qs ? `?${qs}` : ''
}

function wrap(key, value) {
    if (value && typeof value === 'object' && key in value) {
        return value
    }

    return { [key]: value }
}

export class OxidAuthClient {
    constructor(host, opts = {}) {
        if (!host) {
            throw new OxidAuthError('NO_HOST', 'host is required')
        }

        let parsed

        try {
            parsed = new URL(String(host))
        } catch (err) {
            throw new OxidAuthError('INVALID_HOST', err)
        }

        // Rust's `Url::join("/api/v1")` rejects non-base URLs (mailto:, data:,
        // file:) whose origin is the opaque "null"; fetch cannot address them.
        if (parsed.origin === 'null') {
            throw new OxidAuthError('INVALID_HOST', `host must be an http(s) origin: ${host}`)
        }

        this._host = parsed.origin

        const keysetMaxAge =
            opts.keyset_max_age_secs ??
            opts.public_keys_ttl_secs ??
            DEFAULT_OPTS.keyset_max_age_secs

        this._opts = {
            ...DEFAULT_OPTS,
            ...opts,
            keyset_max_age_secs: keysetMaxAge,
            refresh_buffer_secs:
                opts.refresh_buffer_secs ?? DEFAULT_OPTS.refresh_buffer_secs,
        }

        this._storage = opts.storage || new LocalStorage()
        this._token = null
        this._decoded = null
        this._refreshPromise = null
        this._keyset = null
        this._autoRefreshTimer = null
        this._autoRefreshGeneration = 0
    }

    buildUsernamePassword(clientKey) {
        return new UsernamePassword(this, clientKey)
    }

    buildOAuth2() {
        return new OAuth2(this)
    }

    async getToken() {
        if (this._token) {
            return this._token
        }

        let token = await this._storage.get(JWT_KEY)

        if (!token) {
            const legacy = await this._storage.get(LEGACY_TOKEN_KEY)

            if (legacy) {
                token = legacy
                await this._storage.set(JWT_KEY, token)
                await this._storage.remove(LEGACY_TOKEN_KEY)
            }
        }

        this._token = token || null

        return this._token || undefined
    }

    async setToken(value) {
        this._token = value || null
        this._decoded = null

        if (value) {
            await this._storage.set(JWT_KEY, value)
        } else {
            await this._storage.remove(JWT_KEY)
        }
    }

    async getRefreshToken() {
        return await this._storage.get(REFRESH_TOKEN_KEY)
    }

    async setRefreshToken(value) {
        if (value) {
            await this._storage.set(REFRESH_TOKEN_KEY, value)
        } else {
            await this._storage.remove(REFRESH_TOKEN_KEY)
        }
    }

    async clearToken() {
        await this._settleRefresh()
        this._disarmAutoRefresh()
        this._token = null
        this._decoded = null
        this._keyset = null
        this._refreshPromise = null

        await this._storage.reset()
    }

    async clearState() {
        return await this.clearToken()
    }

    withRefreshBuffer(secs) {
        this._opts.refresh_buffer_secs = secs

        return this
    }

    withKeysetMaxAge(secs) {
        this._opts.keyset_max_age_secs = secs

        return this
    }

    async logout() {
        await this.clearToken()
    }

    // Rust holds the state write lock across a refresh exchange, so a logout or
    // adopt that arrives mid-exchange waits for it and then clears. Awaiting the
    // in-flight promise reproduces that ordering: logout cannot be undone by a
    // refresh that lands after it, and adoptRefreshToken cannot return the old
    // exchange instead of adopting the new token.
    async _settleRefresh() {
        if (this._refreshPromise) {
            try {
                await this._refreshPromise
            } catch (_) {
                // the exchange's failure belongs to its caller; the reset still
                // proceeds
            }
        }
    }

    async _resetSession() {
        await this._settleRefresh()
        this._disarmAutoRefresh()
        this._token = null
        this._decoded = null
        this._keyset = null
        this._refreshPromise = null

        await Promise.all([
            this._storage.remove(JWT_KEY),
            this._storage.remove(LEGACY_TOKEN_KEY),
            this._storage.remove(REFRESH_TOKEN_KEY),
            this._storage.remove(PUBLIC_KEYS_KEY),
        ])
    }

    async fetchPublicKeys() {
        let envelope

        try {
            envelope = await this._fetchJson('GET', '/api/v1/public_keys')
        } catch (err) {
            if (err?.type === 'FETCH_ERR') {
                throw new OxidAuthError('FETCH_PUBLIC_KEYS_ERR', err, {
                    reason: 'unable to fetch public keys',
                })
            }

            if (err?.type === 'RESPONSE_PARSE_ERR') {
                throw new OxidAuthError('FETCH_PUBLIC_KEYS_ERR', err, {
                    reason: 'unable to deserialize public keys',
                })
            }

            throw err
        }

        if (!envelope || envelope.success === false) {
            const errors = envelope?.errors
            throw new OxidAuthError('FETCH_PUBLIC_KEYS_ERR', errors ?? 'request failed', {
                errors,
                reason: 'failed to deserialize public keys',
            })
        }

        const keys = envelope.payload?.public_keys

        if (!Array.isArray(keys)) {
            throw new OxidAuthError('FETCH_PUBLIC_KEYS_ERR', 'public_keys payload is not an array', {
                reason: 'failed to deserialize public keys',
            })
        }

        return keys
    }

    async _fetchAndCacheKeyset() {
        const keys = await this.fetchPublicKeys()

        if (!keys.length) {
            throw new OxidAuthError('EMPTY_PUBLIC_KEYS', 'no public keys returned')
        }

        const now = Date.now()
        this._keyset = { keys, fetchedAt: now }
        await this._storage.set(PUBLIC_KEYS_KEY, { keys, fetched_at: now })

        return keys
    }

    async getPublicKeys() {
        const now = Date.now()
        const maxAgeMs = this._opts.keyset_max_age_secs * 1000

        if (this._keyset && now - this._keyset.fetchedAt < maxAgeMs) {
            return this._keyset.keys
        }

        const stored = await this._storage.get(PUBLIC_KEYS_KEY)

        if (stored) {
            let keys
            let fetchedAt

            if (Array.isArray(stored)) {
                keys = stored
                fetchedAt = 0
            } else if (stored.keys) {
                keys = stored.keys
                fetchedAt = stored.fetched_at ?? 0
            }

            if (keys && keys.length && now - fetchedAt < maxAgeMs) {
                this._keyset = { keys, fetchedAt }
                return keys
            }
        }

        return await this._fetchAndCacheKeyset()
    }

    async _verifyWithKeyset(rawJwt, flexible, keys) {
        const payload = decodePayloadUnverified(rawJwt)

        if (isCredentialToken(rawJwt, payload)) {
            throw new OxidAuthError('TOKEN_NOT_VALID', 'credential tokens are not session tokens')
        }

        const publicKeys = keys ?? (await this.getPublicKeys())

        try {
            return await verifyJwtWithKeys(rawJwt, publicKeys, { flexible })
        } catch (err) {
            // Rust's verify_with_keyset_retry (#115): the cached keyset may
            // predate a rotation the token was signed with. Re-fetch once
            // and retry; the fresh keyset is the server's truth and is
            // cached even when the token it rejects is about to fail.
            const fresh = await this._fetchAndCacheKeyset()

            return await verifyJwtWithKeys(rawJwt, fresh, { flexible })
        }
    }

    // Auth-time verification: raw PEM keys only, mirroring the Rust client's
    // `verify_auth_jwt`.
    async _verifyJwtStrict(rawJwt, keys) {
        return await this._verifyWithKeyset(rawJwt, false, keys)
    }

    // Session/refresh/recover verification: raw PEM then base64 PEM,
    // mirroring the Rust client's `verify_session_jwt`.
    async _verifySessionJwt(rawJwt, keys) {
        return await this._verifyWithKeyset(rawJwt, true, keys)
    }

    async _verifyToken(rawJwt) {
        let payload

        try {
            payload = decodePayloadUnverified(rawJwt)
        } catch (_) {
            return { needsRefresh: true, payload: undefined }
        }

        let credential

        try {
            credential = isCredentialToken(rawJwt, payload)
        } catch (_) {
            return { needsRefresh: true, payload }
        }

        if (credential) {
            throw new OxidAuthError('TOKEN_NOT_VALID', 'credential tokens are not session tokens')
        }

        if (this._decoded) {
            if (needsRefresh(this._decoded, this._opts.refresh_buffer_secs)) {
                return { needsRefresh: true, payload: this._decoded }
            }

            return { payload: this._decoded }
        }

        try {
            const verified = await this._verifySessionJwt(rawJwt)
            this._decoded = verified

            if (needsRefresh(verified, this._opts.refresh_buffer_secs)) {
                return { needsRefresh: true, payload: verified }
            }

            return { payload: verified }
        } catch (err) {
            if (err?.type === 'TOKEN_EXPIRED' || err?.type === 'TOKEN_NOT_VALID') {
                return { needsRefresh: true, payload }
            }

            throw err
        }
    }

    async validateToken() {
        const raw = await this.getToken()

        if (!raw) {
            throw new OxidAuthError(
                'NO_TOKEN_FOUND_ERR',
                'no token was found, you may need to authenticate first',
            )
        }

        const result = await this._verifyToken(raw)

        if (result.needsRefresh) {
            const jwt = await this.refresh()
            return this._decoded ?? (await this._verifySessionJwt(jwt))
        }

        return result.payload
    }

    async fetchValidToken() {
        return await this.validateToken()
    }

    async fetchValidJWT() {
        await this.validateToken()

        return await this.getToken()
    }

    async getJwt() {
        return await this.fetchValidJWT()
    }

    async getJwtDecoded() {
        return await this.validateToken()
    }

    async refresh() {
        if (this._refreshPromise) {
            return this._refreshPromise
        }

        this._refreshPromise = this._doRefresh().finally(() => {
            this._refreshPromise = null
        })

        return this._refreshPromise
    }

    async _doRefresh() {
        // A forced fresh `GET /public_keys` stays ahead of the exchange: an
        // unreachable or empty keyset fails the refresh before the single-use
        // refresh token is spent, and the verification below rides the
        // server's current truth, not a possibly stale cache.
        const keys = await this._fetchAndCacheKeyset()

        const oldRefresh = await this.getRefreshToken()

        if (!oldRefresh) {
            throw new OxidAuthError(
                'NO_REFRESH_TOKEN_FOR_EXCHANGE',
                'no refresh token found',
            )
        }

        const envelope = await this._fetchJson('POST', '/api/v1/refresh_tokens', {
            refresh_token: oldRefresh,
        })
        const payload = this._unwrap(envelope, 'EXCHANGE_REFRESH_TOKEN_ERR')
        const { jwt, refresh_token } = payload || {}

        if (!jwt || !refresh_token) {
            throw new OxidAuthError(
                'EXCHANGE_REFRESH_TOKEN_ERR',
                'refresh response missing jwt or refresh_token',
                { reason: 'unable to make request for new refresh token' },
            )
        }

        const decoded = await this._verifySessionJwt(jwt, keys)
        await this.setToken(jwt)
        await this.setRefreshToken(refresh_token)
        this._decoded = decoded
        this._armAutoRefresh(jwt)

        return jwt
    }

    async exchangeToken() {
        return await this.refresh()
    }

    // Auth-aware `POST /refresh_tokens` that returns the payload without
    // installing a session — the raw counterpart of `refresh()`.
    async exchangeRefreshToken(params) {
        const envelope = await this.requestRaw('POST', '/refresh_tokens', params)

        return this._unwrap(envelope, 'EXCHANGE_REFRESH_TOKEN_ERR', {
            resource: Resource.REFRESH_TOKEN,
            method: 'exchange_refresh_token',
            kind: ClientErrorKind.APIResponseError,
        })
    }

    async _installSession(jwt, refreshToken, keys) {
        const decoded = await this._verifyJwtStrict(jwt, keys)
        await this.setToken(jwt)
        await this.setRefreshToken(refreshToken)
        this._decoded = decoded
        this._armAutoRefresh(jwt)
    }

    async authenticate(clientKey, username, password) {
        return await this._auth(clientKey, { username, password })
    }

    // Machine-credential sign-in (#125, client-key authority strategy): the
    // raw credential JWT rides the body once and is exchanged for a session
    // on the same `POST /auth/authenticate` contract as username/password,
    // different `params`. The credential is never stored; the session it
    // buys is.
    async authenticateWithCredential(clientKey, credential) {
        return await this._auth(clientKey, { credential })
    }

    async _auth(clientKey, params) {
        const keys = await this.getPublicKeys()

        const envelope = await this._fetchJson('POST', '/api/v1/auth/authenticate', {
            client_key: clientKey,
            params,
        })
        const payload = this._unwrap(envelope, 'AUTHENTICATE_ERR')

        await this._installSession(payload.jwt, payload.refresh_token, keys)

        return payload.jwt
    }

    // Mirrors Rust's `register`: returns the RegisterRes payload without
    // installing a session.
    async register(clientKey, params) {
        return await this.registerRaw({ client_key: clientKey, params })
    }

    // Auth-aware `POST /auth/register` that returns the payload without
    // installing a session (same as `register()`).
    async registerRaw(params) {
        const envelope = await this.requestRaw('POST', '/auth/register', params)

        return this._unwrap(envelope, 'REGISTER_ERR', {
            resource: Resource.AUTH,
            method: 'register',
        })
    }

    async validateTOTP(clientKey, code) {
        const pending = await this.getToken()

        if (!pending) {
            throw new OxidAuthError(
                'NO_TOKEN_FOUND_ERR',
                'no pending token was found, authenticate first',
            )
        }

        const keys = await this.getPublicKeys()

        const envelope = await this._fetchJson(
            'POST',
            '/api/v1/totp/validate',
            { code, client_key: clientKey },
            { Authorization: `Bearer ${pending}` },
        )
        const payload = this._unwrap(envelope, 'AUTHENTICATE_ERR', {
            reason: 'failed totp validation response',
        })

        await this._installSession(payload.jwt, payload.refresh_token, keys)

        return payload.jwt
    }

    async adoptRefreshToken(refreshToken) {
        await this._resetSession()
        await this.setRefreshToken(refreshToken)

        return await this.refresh()
    }

    // Mirrors Rust's `username_password_forgot_password`: returns the full
    // response envelope. The api's failure path is a payloadless success
    // (failure blinding), so callers must not assume a payload.
    async forgotPassword(paramsOrClientKey, username) {
        const { first: clientKey, second: name } = normalizePair(
            paramsOrClientKey,
            username,
            'client_key',
            'username',
        )

        // The identity rides tenant-scoped (`client_key` + `username`),
        // never a bare `user_id` — the cross-tenant reach the 0.14.x api
        // closed.
        return await this.requestRaw('POST', '/auth/username_password/forgot_password', {
            client_key: clientKey,
            username: name,
        })
    }

    async updatePassword(params) {
        const envelope = await this.requestRaw('POST', '/auth/username_password/update_password', params)

        return this._unwrap(envelope, 'UPDATE_PASSWORD_ERR')
    }

    async oauth2Redirect(clientKey, email) {
        const body = { client_key: clientKey }

        if (email !== undefined) {
            body.email = email
        }

        const envelope = await this.requestRaw('POST', '/auth/oauth2/redirect', body)
        const payload = this._unwrap(envelope, 'AUTHENTICATE_ERR', {
            kind: ClientErrorKind.APIResponseError,
            reason: undefined,
        })

        return payload?.redirect_url
    }

    // Raw counterparts that return the full response envelope.
    async forgotPasswordRaw(paramsOrClientKey, username) {
        return await this.forgotPassword(paramsOrClientKey, username)
    }

    async updatePasswordRaw(params) {
        return await this.requestRaw('POST', '/auth/username_password/update_password', params)
    }

    async oauth2RedirectRaw(clientKey, email) {
        const body = { client_key: clientKey }

        if (email !== undefined) {
            body.email = email
        }

        return await this.requestRaw('POST', '/auth/oauth2/redirect', body)
    }

    async can(permission) {
        const value = normalizeOne(permission, 'permission')

        if (!value) {
            throw new OxidAuthError(
                'NO_PERMISSION_TO_CHECK',
                'no permission provided to check against',
            )
        }

        const headers = await this._authHeaders()
        const envelope = await this._fetchJson(
            'GET',
            `/api/v1/can/${seg(value)}`,
            undefined,
            headers,
        )

        return this._unwrap(envelope, 'CHECK_PERMISSION_ERR', {
            resource: Resource.PERMISSION,
            method: 'can',
        })
    }

    async checkPermission(permission) {
        return await this.can(permission)
    }

    async _authHeaders() {
        const token = await this.getToken()

        if (!token) {
            return {}
        }

        const jwt = await this.fetchValidJWT()

        return { Authorization: `Bearer ${jwt}` }
    }

    async _fetchJson(method, path, body, headers = {}) {
        const url = `${this._host}${path}`
        const opts = {
            method,
            headers: { 'Content-Type': 'application/json', ...headers },
        }

        if (body !== undefined && method !== 'GET' && method !== 'HEAD') {
            opts.body = JSON.stringify(body)
        }

        let response

        try {
            response = await fetch(url, opts)
        } catch (err) {
            throw new OxidAuthError('FETCH_ERR', err)
        }

        try {
            return await response.json()
        } catch (err) {
            throw new OxidAuthError('RESPONSE_PARSE_ERR', err)
        }
    }

    _unwrap(envelope, errorType, meta = {}) {
        if (!envelope || envelope.success === false) {
            const errors = envelope?.errors
            throw new OxidAuthError(errorType, errors ?? 'request failed', { errors, ...meta })
        }

        if (envelope.payload === null || envelope.payload === undefined) {
            // kind/reason belong to the failure branch; EMPTY_PAYLOAD keeps
            // only the resource/method identity, kind from the table.
            const { kind, reason, ...payloadMeta } = meta

            throw new OxidAuthError('EMPTY_PAYLOAD', undefined, payloadMeta)
        }

        return envelope.payload
    }

    async requestRaw(method, path, body, options = {}) {
        const auth = options.auth ?? true
        const headers = auth ? await this._authHeaders() : {}

        return await this._fetchJson(method, `/api/v1${path}`, body, headers)
    }

    async request(method, path, body, options = {}) {
        return await this.requestRaw(method, path, body, options)
    }

    async get(path, query, options = {}) {
        return await this.requestRaw('GET', `${path}${buildQuery(query)}`, undefined, options)
    }

    async post(path, body, options = {}) {
        return await this.requestRaw('POST', path, body, options)
    }

    async put(path, body, options = {}) {
        return await this.requestRaw('PUT', path, body, options)
    }

    async delete(path, body, options = {}) {
        return await this.requestRaw('DELETE', path, body, options)
    }

    async _get(path, query, meta) {
        const envelope = await this.requestRaw('GET', `${path}${buildQuery(query)}`, undefined, { meta })
        return this._unwrap(envelope, 'REQUEST_ERR', meta)
    }

    async _post(path, body, meta) {
        const envelope = await this.requestRaw('POST', path, body, { meta })
        return this._unwrap(envelope, 'REQUEST_ERR', meta)
    }

    async _put(path, body, meta) {
        const envelope = await this.requestRaw('PUT', path, body, { meta })
        return this._unwrap(envelope, 'REQUEST_ERR', meta)
    }

    async _delete(path, body, meta) {
        const envelope = await this.requestRaw('DELETE', path, body, { meta })
        return this._unwrap(envelope, 'REQUEST_ERR', meta)
    }

    _armAutoRefresh(rawJwt) {
        this._disarmAutoRefresh()

        if (!this._opts.auto_refresh) {
            return
        }

        let payload

        try {
            payload = decodePayloadUnverified(rawJwt)
        } catch (_) {
            return
        }

        if (!payload || typeof payload.exp !== 'number') {
            return
        }

        const delayMs =
            payload.exp * 1000 -
            Date.now() -
            this._opts.refresh_buffer_secs * 1000

        if (delayMs <= 0) {
            // Already inside the buffer: a caller-driven rotation will
            // handle it (every session transition re-arms). Arming a
            // zero-lead timer would hot-loop exchanges against the api.
            return
        }

        const generation = this._autoRefreshGeneration
        const clamped = Math.min(delayMs, 0x7fffffff)

        this._autoRefreshTimer = setTimeout(async () => {
            if (generation !== this._autoRefreshGeneration) {
                return
            }

            try {
                const newJwt = await this.refresh()

                if (generation === this._autoRefreshGeneration) {
                    this._armAutoRefresh(newJwt)
                }
            } catch (_) {
                this._disarmAutoRefresh()
            }
        }, clamped)

        if (this._autoRefreshTimer && typeof this._autoRefreshTimer.unref === 'function') {
            this._autoRefreshTimer.unref()
        }
    }

    _disarmAutoRefresh() {
        this._autoRefreshGeneration += 1

        if (this._autoRefreshTimer) {
            clearTimeout(this._autoRefreshTimer)
            this._autoRefreshTimer = null
        }
    }

    // ---- users ---------------------------------------------------------

    async listAllUsers(params = {}) {
        // Rust drops the GET payload (no query params); the api list handlers read none.
        void params
        return await this._get('/users', undefined, { resource: Resource.USER, method: 'list_all_users' })
    }

    async findUserById(paramsOrUserId) {
        const userId = normalizeOne(paramsOrUserId, 'user_id', ['id'])

        return await this._get(`/users/${seg(userId)}`, undefined, { resource: Resource.USER, method: 'find_user_by_id' })
    }

    async findUserByUsername(paramsOrUsername) {
        const username = normalizeOne(paramsOrUsername, 'username')

        return await this._get(`/users/by_username/${seg(username)}`, undefined, { resource: Resource.USER, method: 'find_user_by_username' })
    }

    async findUsersByIds(params) {
        return await this._post('/users/by_ids', params, { resource: Resource.USER, method: 'find_users_by_ids' })
    }

    async createUser(user) {
        return await this._post('/users', wrap('user', user), { resource: Resource.USER, method: 'create_user' })
    }

    async updateUser(paramsOrUserId, user) {
        const userId = normalizeOne(paramsOrUserId, 'user_id', ['id'])

        return await this._put(`/users/${seg(userId)}`, wrap('user', user), { resource: Resource.USER, method: 'update_user' })
    }

    async deleteUser(paramsOrUserId) {
        const userId = normalizeOne(paramsOrUserId, 'user_id', ['id'])

        return await this._delete(`/users/${seg(userId)}`, undefined, { resource: Resource.USER, method: 'delete_user' })
    }

    async listUserRolesByUserId(paramsOrUserId) {
        const userId = normalizeOne(paramsOrUserId, 'user_id', ['id'])

        return await this._get(`/users/${seg(userId)}/roles`, undefined, { resource: Resource.USER_ROLE, method: 'list_user_roles_by_user_id' })
    }

    async createUserRole(paramsOrUserId, roleId) {
        const { first: userId, second: role } = normalizePair(
            paramsOrUserId,
            roleId,
            'user_id',
            'role_id',
        )

        return await this._post(`/users/${seg(userId)}/roles/${seg(role)}`, undefined, { resource: Resource.USER_ROLE, method: 'create_user_role' })
    }

    async deleteUserRole(paramsOrUserId, roleId) {
        const { first: userId, second: role } = normalizePair(
            paramsOrUserId,
            roleId,
            'user_id',
            'role_id',
        )

        return await this._delete(`/users/${seg(userId)}/roles/${seg(role)}`, undefined, { resource: Resource.USER_ROLE, method: 'delete_user_role' })
    }

    async listUserPermissionsByUserId(paramsOrUserId) {
        const userId = normalizeOne(paramsOrUserId, 'user_id', ['id'])

        return await this._get(`/users/${seg(userId)}/permissions`, undefined, { resource: Resource.USER_PERMISSION_GRANT, method: 'list_user_permission_grants_by_user_id' })
    }

    async createUserPermissionGrant(params) {
        return await this._post(
            `/users/${seg(params.user_id)}/permissions/${seg(params.permission)}`,
            undefined,
            { resource: Resource.USER_PERMISSION_GRANT, method: 'create_user_permission_grant' },
        )
    }

    async deleteUserPermissionGrant(params) {
        return await this._delete(
            `/users/${seg(params.user_id)}/permissions/${seg(params.permission)}`,
            undefined,
            { resource: Resource.USER_PERMISSION_GRANT, method: 'delete_user_permission_grant' },
        )
    }

    async listUserAuthoritiesByUserId(paramsOrUserId) {
        const userId = normalizeOne(paramsOrUserId, 'user_id', ['id'])

        return await this._get(`/users/${seg(userId)}/authorities`, undefined, { resource: Resource.USER_AUTHORITY, method: 'list_user_authorities_by_user_id' })
    }

    async createUserAuthority(userId, body) {
        const normalized = body?.user_authority
            ? body
            : {
                  client_key: body?.client_key,
                  user_authority: { params: body?.params },
              }

        return await this._post(
            `/users/${seg(userId)}/authorities`,
            normalized,
            { resource: Resource.USER_AUTHORITY, method: 'create_user_authority' },
        )
    }

    async findUserAuthorityByUserIdAndAuthorityId(paramsOrUserId, authorityId) {
        const { first: userId, second: authority } = normalizePair(
            paramsOrUserId,
            authorityId,
            'user_id',
            'authority_id',
        )

        return await this._get(
            `/users/${seg(userId)}/authorities/${seg(authority)}`,
            undefined,
            { resource: Resource.USER_AUTHORITY, method: 'find_user_authority_by_user_id_and_authority_id' },
        )
    }

    async updateUserAuthority(paramsOrUserId, authorityId, bodyParams) {
        let userId
        let authority
        let params

        if (paramsOrUserId && typeof paramsOrUserId === 'object') {
            userId = paramsOrUserId.user_id
            authority = paramsOrUserId.authority_id
            params = paramsOrUserId.params
        } else {
            userId = paramsOrUserId
            authority = authorityId
            params = bodyParams
        }

        return await this._put(
            `/users/${seg(userId)}/authorities/${seg(authority)}`,
            { params },
            { resource: Resource.USER_AUTHORITY, method: 'update_user_authority' },
        )
    }

    async deleteUserAuthority(paramsOrUserId, authorityId) {
        const { first: userId, second: authority } = normalizePair(
            paramsOrUserId,
            authorityId,
            'user_id',
            'authority_id',
        )

        return await this._delete(
            `/users/${seg(userId)}/authorities/${seg(authority)}`,
            undefined,
            { resource: Resource.USER_AUTHORITY, method: 'delete_user_authority' },
        )
    }

    // ---- credentials (#125) ------------------------------------------------

    async mintCredential(paramsOrUserId, authorityId, expiresIn) {
        const { first: userId, second: authority } = normalizePair(
            paramsOrUserId,
            authorityId,
            'user_id',
            'authority_id',
        )

        const expires_in =
            paramsOrUserId && typeof paramsOrUserId === 'object'
                ? (paramsOrUserId.expires_in ?? paramsOrUserId.expiresIn)
                : expiresIn

        // The ids ride the URL AND the body; the body is authoritative and a
        // mismatch is a 400. `expires_in` is REQUIRED — no server default,
        // no never-expiring credential.
        return await this._post(
            `/users/${seg(userId)}/authorities/${seg(authority)}/credential`,
            { user_id: userId, authority_id: authority, expires_in },
            { resource: Resource.USER_AUTHORITY, method: 'mint_credential' },
        )
    }

    async revokeCredential(paramsOrUserId, authorityId) {
        const { first: userId, second: authority } = normalizePair(
            paramsOrUserId,
            authorityId,
            'user_id',
            'authority_id',
        )

        // No body: the generation bump kills every earlier credential for
        // the identity at once.
        return await this._post(
            `/users/${seg(userId)}/authorities/${seg(authority)}/credential/revoke`,
            undefined,
            { resource: Resource.USER_AUTHORITY, method: 'revoke_credential' },
        )
    }

    // ---- authorities ---------------------------------------------------

    async listAllAuthorities(params = {}) {
        // Rust drops the GET payload (no query params); the api list handlers read none.
        void params
        return await this._get('/authorities', undefined, { resource: Resource.AUTHORITY, method: 'list_all_authorities' })
    }

    async findAuthorityById(paramsOrAuthorityId) {
        const authorityId = normalizeOne(paramsOrAuthorityId, 'authority_id', ['id'])

        return await this._get(`/authorities/${seg(authorityId)}`, undefined, { resource: Resource.AUTHORITY, method: 'find_authority_by_id' })
    }

    async findAuthorityByStrategy(paramsOrStrategy) {
        const strategy = normalizeOne(paramsOrStrategy, 'strategy')

        return await this._get(`/authorities/by_strategy/${seg(strategy)}`, undefined, { resource: Resource.AUTHORITY, method: 'find_authority_by_strategy' })
    }

    async createAuthority(authority) {
        return await this._post('/authorities', wrap('authority', authority), { resource: Resource.AUTHORITY, method: 'create_authority' })
    }

    async updateAuthority(paramsOrAuthorityId, params) {
        const authorityId = normalizeOne(paramsOrAuthorityId, 'authority_id', ['id'])

        return await this._put(
            `/authorities/${seg(authorityId)}`,
            wrap('authority', params),
            { resource: Resource.AUTHORITY, method: 'update_authority' },
        )
    }

    async deleteAuthority(paramsOrAuthorityId) {
        const authorityId = normalizeOne(paramsOrAuthorityId, 'authority_id', ['id'])

        return await this._delete(`/authorities/${seg(authorityId)}`, undefined, { resource: Resource.AUTHORITY, method: 'delete_authority' })
    }

    // ---- roles ---------------------------------------------------------

    async listAllRoles(params = {}) {
        // Rust ignores the params entirely (it passes None to GET).
        void params
        return await this._get('/roles', undefined, { resource: Resource.ROLE, method: 'list_all_roles' })
    }

    async findRoleById(paramsOrRoleId) {
        const roleId = normalizeOne(paramsOrRoleId, 'role_id', ['id'])

        return await this._get(`/roles/${seg(roleId)}`, undefined, { resource: Resource.ROLE, method: 'find_role_by_id' })
    }

    async findRoleByName(paramsOrName) {
        const name = normalizeOne(paramsOrName, 'name')

        return await this._get(`/roles/by_name/${seg(name)}`, undefined, { resource: Resource.ROLE, method: 'find_role_by_name' })
    }

    async createRole(role) {
        return await this._post('/roles', wrap('role', role), { resource: Resource.ROLE, method: 'create_role' })
    }

    async updateRole(paramsOrRoleId, role) {
        const roleId = normalizeOne(paramsOrRoleId, 'role_id', ['id'])

        return await this._put(`/roles/${seg(roleId)}`, wrap('role', role), { resource: Resource.ROLE, method: 'update_role' })
    }

    async deleteRole(paramsOrRoleId) {
        const roleId = normalizeOne(paramsOrRoleId, 'role_id', ['id'])

        return await this._delete(`/roles/${seg(roleId)}`, undefined, { resource: Resource.ROLE, method: 'delete_role' })
    }

    async listRolePermissionGrantsByRoleId(paramsOrRoleId) {
        const roleId = normalizeOne(paramsOrRoleId, 'role_id', ['id'])

        return await this._get(`/roles/${seg(roleId)}/permissions`, undefined, { resource: Resource.ROLE_PERMISSION_GRANT, method: 'list_role_permission_grants_by_role_id' })
    }

    async createRolePermissionGrant(params) {
        return await this._post(
            `/roles/${seg(params.role_id)}/permissions/${seg(params.permission)}`,
            undefined,
            { resource: Resource.ROLE_PERMISSION_GRANT, method: 'create_role_permission_grant' },
        )
    }

    async deleteRolePermissionGrant(params) {
        return await this._delete(
            `/roles/${seg(params.role_id)}/permissions/${seg(params.permission)}`,
            undefined,
            { resource: Resource.ROLE_PERMISSION_GRANT, method: 'delete_role_permission_grant' },
        )
    }

    async listRoleRoleGrantChildren(roleId) {
        return await this._get(`/roles/${seg(roleId)}/roles`)
    }

    async createRoleRoleGrant(params) {
        const { roleId, childRoleId } = normalizeRoleGrant(params)

        return await this._post(
            `/roles/${seg(roleId)}/roles/${seg(childRoleId)}`,
            undefined,
            { resource: Resource.ROLE_ROLE_GRANT, method: 'create_role_role_grant' },
        )
    }

    async deleteRoleRoleGrant(params) {
        const { roleId, childRoleId } = normalizeRoleGrant(params)

        return await this._delete(
            `/roles/${seg(roleId)}/roles/${seg(childRoleId)}`,
            undefined,
            { resource: Resource.ROLE_ROLE_GRANT, method: 'delete_role_role_grant' },
        )
    }

    // ---- permissions ---------------------------------------------------

    async listAllPermissions(params = {}) {
        // Rust drops the GET payload (no query params); the api list handlers read none.
        void params
        return await this._get('/permissions', undefined, { resource: Resource.PERMISSION, method: 'list_all_permissions' })
    }

    async findPermissionByParts(paramsOrPermission) {
        const permission = normalizeOne(paramsOrPermission, 'permission')

        return await this._get(`/permissions/${seg(permission)}`, undefined, { resource: Resource.PERMISSION, method: 'find_permission_by_parts' })
    }

    async createPermission(paramsOrPermission) {
        const permission = normalizeOne(paramsOrPermission, 'permission')

        return await this._post(`/permissions/${seg(permission)}`, undefined, { resource: Resource.PERMISSION, method: 'create_permission' })
    }

    async deletePermission(paramsOrPermission) {
        const permission = normalizeOne(paramsOrPermission, 'permission')

        return await this._delete(`/permissions/${seg(permission)}`, undefined, { resource: Resource.PERMISSION, method: 'delete_permission' })
    }

    // ---- invitations ---------------------------------------------------

    async listAllInvitations(params = {}) {
        // The api reads Query<Pagination> here (0.14.1): page/per_page/filters
        // ride the query string. Unlike the other list wrappers, params are
        // NOT dropped — the Rust client's GET payload drop means it never
        // paginates; JS serializes the query instead.
        return await this._get('/invitations', params, { resource: Resource.USER, method: 'list_all_invitations' })
    }

    async findInvitation(paramsOrInvitationId) {
        const invitationId = normalizeOne(paramsOrInvitationId, 'invitation_id', ['id'])

        return await this._get(`/invitations/${seg(invitationId)}`, undefined, { resource: Resource.USER, method: 'find_invitation' })
    }

    async createInvitation(invitation) {
        return await this._post('/invitations', wrap('invitation', invitation), { resource: Resource.USER, method: 'create_invitation' })
    }

    async deleteInvitation(paramsOrId) {
        const invitation =
            typeof paramsOrId === 'object' && paramsOrId !== null
                ? paramsOrId.invitation ?? paramsOrId
                : { id: paramsOrId }

        return await this._delete(
            `/invitations/${seg(invitation.id)}`,
            { invitation },
            { resource: Resource.USER, method: 'delete_invitation' },
        )
    }

    async acceptInvitation(params) {
        const { invitation_id, user, user_authority } = params

        return await this._post(
            `/invitations/${seg(invitation_id)}`,
            { user, user_authority },
            { resource: Resource.USER, method: 'accept_invitation' },
        )
    }

    // ---- settings ------------------------------------------------------

    async fetchSetting(paramsOrKey) {
        const key = normalizeOne(paramsOrKey, 'key')

        return await this._get(`/settings/${seg(key)}`, undefined, { resource: Resource.SETTING, method: 'fetch_setting' })
    }

    async saveSetting(params) {
        return await this._post('/settings', wrap('setting', params), { resource: Resource.SETTING, method: 'save_setting' })
    }

    // ---- public keys ---------------------------------------------------

    async listAllPublicKeys() {
        return await this._get('/public_keys', undefined, { resource: Resource.PUBLIC_KEY, method: 'list_all_public_keys' })
    }

    async findPublicKeyById(paramsOrPublicKeyId) {
        const publicKeyId = normalizeOne(paramsOrPublicKeyId, 'public_key_id', ['id'])

        return await this._get(`/public_keys/${seg(publicKeyId)}`, undefined, { resource: Resource.PUBLIC_KEY, method: 'find_public_key_by_id' })
    }

    async createPublicKey() {
        return await this._post('/public_keys', undefined, { resource: Resource.PUBLIC_KEY, method: 'create_public_key' })
    }

    async deletePublicKey(paramsOrPublicKeyId) {
        const publicKeyId = normalizeOne(paramsOrPublicKeyId, 'public_key_id', ['id'])

        return await this._delete(`/public_keys/${seg(publicKeyId)}`, undefined, { resource: Resource.PUBLIC_KEY, method: 'delete_public_key' })
    }

    // ---- meta ----------------------------------------------------------

    async healthcheck() {
        return await this.request('GET', '/__meta/healthcheck', undefined, { auth: false })
    }

    async livecheck() {
        return await this.request('GET', '/__meta/livecheck', undefined, { auth: false })
    }
}

function normalizePair(paramsOrFirst, second, firstKey, secondKey) {
    if (paramsOrFirst && typeof paramsOrFirst === 'object') {
        const first = paramsOrFirst[firstKey] ?? paramsOrFirst.user_id
        const secondValue =
            paramsOrFirst[secondKey] ??
            paramsOrFirst.role_id ??
            paramsOrFirst.authority_id

        return { first, second: secondValue }
    }

    return { first: paramsOrFirst, second }
}

function normalizeOne(value, key, aliases = []) {
    if (value && typeof value === 'object') {
        if (value[key] !== undefined && value[key] !== null) {
            return value[key]
        }

        for (const alias of aliases) {
            if (value[alias] !== undefined && value[alias] !== null) {
                return value[alias]
            }
        }

        return value
    }

    return value
}

function normalizeRoleGrant(params) {
    const roleId = params.role_id ?? params.parent_id
    const childRoleId = params.child_role_id ?? params.child_id

    return { roleId, childRoleId }
}

export class UsernamePassword {
    constructor(client, clientKey) {
        this._client = client
        this._clientKey = clientKey
    }

    async authenticate(username, password) {
        return await this._client.authenticate(
            this._clientKey,
            username,
            password,
        )
    }

    async validateEmailCode(code) {
        return await this._client.validateTOTP(this._clientKey, code)
    }
}

export class OAuth2 {
    constructor(client) {
        this._client = client
    }

    async redirect(clientKey, email) {
        return await this._client.oauth2Redirect(clientKey, email)
    }
}
