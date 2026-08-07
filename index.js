import * as jose from 'jose'

const TOKEN_KEY = 'OXIDAUTH_TOKEN'
const REFRESH_TOKEN_KEY = 'OXIDAUTH_REFRESH_TOKEN'
const PUBLIC_KEYS_KEY = 'OXIDAUTH_PUBLIC_KEYS'
const OXIDAUTH_MUTEX_KEY = 'OXIDAUTH_MUTEX_KEY'

const DEFAULT_OPTS = {
        public_keys_ttl_secs: 120,
}

export class OxidAuthClient {
        constructor(host, opts = DEFAULT_OPTS) {
            this._host = host
            this._opts = opts
            this._storage = opts.storage || new LocalStorage()

            this._unlock()

            this._public_keys_exp_at = null
            this._jwt = null
            this._locked = false
        }

        buildUsernamePassword(client_key) {
            return new UsernamePassword(this, client_key)
        }

        buildOAuth2() {
            return new OAuth2(this)
        }

        /**
            * Verify the stored JWT against the current public keys.
            * If the JWT is expired, refresh it using the refresh token
            * and retry. Returns the verified claims payload.
            *
            * This is the primary entry point for any operation that
            * requires a valid JWT - callers should not need to
            * manually call validate or fetch first.
            */
        async fetchValidClaims() {
            if (await this._isLocked()) {
                return new Promise((resolve, reject) => {
                    setTimeout(() => {
                        this.fetchValidClaims()
                            .then((result) => resolve(result))
                            .catch((err) => reject(err))
                    }, 250)
                })
            }

            const publicKeys = await this._getPublicKeys()

            const promises = publicKeys.map(async (key) => {
                let publicKey

                try {
                    publicKey = await jose.importSPKI(key, 'RS256')
                } catch (err) {
                    throw new OxidAuthError('IMPORT_SPKI_ERR', err)
                }

                try {
                    return await this._verifyJwtWith(publicKey)
                } catch (err) {
                    if (`${err}`.includes('"exp" claim timestamp check failed')) {
                        await this._lock()

                        try {
                            await this._refreshJwt()
                        } finally {
                            await this._unlock()
                        }

                        return this.fetchValidClaims()
                    } else {
                        throw new OxidAuthError('TOKEN_NOT_VALID', err)
                    }
                }
            })

            try {
                return await Promise.any(promises)
            } catch (err) {
                throw new OxidAuthError('VALIDATE_TOKEN_ERR', err)
            }
        }

        /**
            * Re-fetch the JWT and refresh token using the stored
            * refresh token. Stores both back to localStorage.
            */
        async _refreshJwt() {
            const url = `${this._host}/api/v1/refresh_tokens`

            const oldRefreshToken = await this._getRefreshToken()

            if (!oldRefreshToken) {
                throw new OxidAuthError(
                    'NO_REFRESH_TOKEN_FOR_EXCHANGE',
                    'no refresh token found',
                )
            }

            const body = JSON.stringify({ refresh_token: oldRefreshToken })

            const opts = {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body,
            }

            const { jwt, refresh_token } = await fetch(url, opts)
                .then((res) => res.json())
                .then((res) => {
                    if (res.success === false) {
                        throw new OxidAuthError('EXCHANGE_REFRESH_TOKEN_ERR', res?.errors)
                    }

                    return res.payload
                })
                .catch((err) => {
                    throw new OxidAuthError('EXCHANGE_REFRESH_TOKEN_ERR', err)
                })

            await this._setJwt(jwt)
            await this._setRefreshToken(refresh_token)
        }

        async clear() {
            await this._storage.reset()

            this._public_keys_exp_at = null
            this._jwt = null
        }

        /**
            * Fetch public keys from the network, with an in-memory cache.
            * Returns the cache if it is still fresh, otherwise fetches
            * the current keys and updates the cache.
            */
        async _getPublicKeys() {
            let publicKeys = await this._storage.get(PUBLIC_KEYS_KEY)

            if (this?._public_keys_exp_at < new Date() || !publicKeys) {
                publicKeys = await this._fetchPublicKeys()

                await this._storage.set(PUBLIC_KEYS_KEY, publicKeys)

                this._public_keys_exp_at =
                    Date.now() +
                    (this._opts?.public_keys_ttl_secs ||
                        DEFAULT_OPTS.public_keys_ttl_secs) *
                        60 *
                        1000
            }

            return publicKeys?.map((obj) => obj.public_key)
        }

        /**
            * Always fetches fresh public keys from the network.
            * Does NOT update the cache.
            */
        async _fetchPublicKeys() {
            const url = `${this._host}/api/v1/public_keys`

            const opts = { headers: { 'Content-Type': 'application/json' } }

            return fetch(url, opts)
                .then((res) => {
                    if (res.success === false) {
                        throw new OxidAuthError('FETCH_PUBLIC_KEYS_ERR', res?.errors)
                    }

                    return res.payload
                })
                .catch((err) => {
                    throw new OxidAuthError('FETCH_PUBLIC_KEYS_ERR', err)
                })
        }

        // -- JWT --

        async _getJwt() {
            try {
                if (!this._jwt) {
                    const token = await this._storage.get(TOKEN_KEY)

                    this._jwt = token
                }

                return this._jwt
            } catch (_) {
                return undefined
            }
        }

        async _getClaims() {
            const jwt = await this._getJwt()

            if (!jwt) {
                throw new OxidAuthError(
                    'NO_JWT_FOUND',
                    'no JWT was found, you may need to authenticate first',
                )
            }

            return jwt
        }

        async _setJwt(value) {
            this._jwt = value

            await this._storage.set(TOKEN_KEY, value)
        }

        // -- Refresh Token --

        async _getRefreshToken() {
            return await this._storage.get(REFRESH_TOKEN_KEY)
        }

        async _setRefreshToken(value) {
            return await this._storage.set(REFRESH_TOKEN_KEY, value)
        }

        async _verifyJwtWith(key) {
            const jwt = await this._getClaims()

            const { payload } = await jose.jwtVerify(jwt, key)

            return payload
        }

        // -- Mutex / Locking --

        async _wait(depth = 600) {
            if (depth === 0) {
                return false
            }

            if (await this._isLocked()) {
                return new Promise((resolve) => {
                    setTimeout(async () => {
                        await this._wait(depth - 1)

                        resolve(true)
                    }, 50)
                })
            }

            return true
        }

        async _lock() {
            if (await this._isLocked()) {
                if (!(await this._wait())) {
                    throw new OxidAuthError('MUTEX_LOCK_ERR', 'failed to get mutex')
                }
            }

            return await this._storage.set(OXIDAUTH_MUTEX_KEY, true)
        }

        async _isLocked() {
            return await this._storage.get(OXIDAUTH_MUTEX_KEY)
        }

        async _unlock() {
            return await this._storage.set(OXIDAUTH_MUTEX_KEY, false)
        }

        // -- Public API (non-async-internal) --

        async checkPermission(permission) {
            const url = `${this._host}/api/v1/can/${permission}`

            if (!permission) {
                throw new OxidAuthError(
                    'NO_PERMISSION_TO_CHECK',
                    'no permission provided to check against',
                )
            }

            const headers = {
                'Content-Type': 'application/json',
            }

            const jwt = await this._getJwt()

            if (jwt !== undefined && jwt !== null && jwt.trim() !== '') {
                headers['Authorization'] = `Bearer ${jwt}`
            }

            const opts = { headers }

            return fetch(url, opts)
                .then((res) => res.json())
                .then((res) => {
                    if (res.success === false) {
                        throw new OxidAuthError('CHECK_PERMISSION_ERR', res?.errors)
                    }

                    return res.payload
                })
                .catch((err) => {
                    throw new OxidAuthError('CHECK_PERMISSION_ERR', err)
                })
        }
}

class LocalStorage {
        async get(key) {
            try {
                const raw = localStorage.getItem(key)

                if (!raw) {
                    return undefined
                }

                try {
                    return JSON.parse(raw)
                } catch (err) {
                    return undefined
                }
            } catch (err) {
                throw new OxidAuthError('STORAGE_GET_ERR', err)
            }
        }

        async set(key, value) {
            try {
                localStorage.setItem(key, JSON.stringify(value))
            } catch (err) {
                throw new OxidAuthError('STORAGE_SET_ERR', err)
            }
        }

        async remove(key) {
            try {
                localStorage.removeItem(key)
            } catch (err) {
                throw new OxidAuthError('STORAGE_REMOVE_ERR', err)
            }
        }

        async reset() {
            try {
                this.remove(TOKEN_KEY)
                this.remove(PUBLIC_KEYS_KEY)
                this.remove(REFRESH_TOKEN_KEY)
            } catch (err) {
                throw new OxidAuthError('STORAGE_RESET_ERR', err)
            }
        }
}

export class OxidAuthError extends Error {
        constructor(type, err) {
            super(err)
            console.log('OxidauthError', type, err)
            this.name = type
            this.message = err
        }
}

export class UsernamePassword {
        constructor(client, clientKey) {
            this._client = client
            this._clientKey = clientKey
        }

        async authenticate(username, password) {
            const url = `${this._client._host}/api/v1/auth/authenticate`

            const body = JSON.stringify({
                client_key: this._clientKey,
                params: { username, password },
            })

            const opts = {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body,
            }

            const { jwt, refresh_token } = await fetch(url, opts)
                .then((res) => res.json())
                .then((res) => {
                    if (res.success === false) {
                        throw new OxidAuthError('AUTHENTICATE_ERR', res?.errors)
                    }

                    return res.payload
                })
                .catch((err) => {
                    throw new OxidAuthError('AUTHENTICATE_ERR', err)
                })

            await this._client._setJwt(jwt)
            await this._client._setRefreshToken(refresh_token)

            return jwt
        }

        async validateEmailCode(code) {
            const url = `${this._client._host}/api/v1/totp/validate`
            const oldJwt = await this._client._getJwt()

            const body = JSON.stringify({
                code,
                client_key: this._clientKey,
            })

            const opts = {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${oldJwt}`,
                },
                body,
            }

            const { jwt, refresh_token } = await fetch(url, opts)
                .then((res) => res.json())
                .then((res) => {
                    if (res.success === false) {
                        throw new OxidAuthError('AUTHENTICATE_ERR', res?.errors)
                    }

                    return res.payload
                })
                .catch((err) => {
                    throw new OxidAuthError('AUTHENTICATE_ERR', err)
                })

            await this._client._setJwt(jwt)
            await this._client._setRefreshToken(refresh_token)

            return jwt
        }
}

export class OAuth2 {
        constructor(client) {
            this._client = client
        }

        async redirect(client_key, email) {
            const url = `${this._client._host}/api/v1/auth/oauth2/redirect`

            const body = JSON.stringify({
                client_key,
                email,
            })

            const opts = {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body,
            }

            const { redirect_url } = await fetch(url, opts)
                .then((res) => res.json())
                .then((res) => {
                    if (res.success === false) {
                        throw new OxidAuthError('AUTHENTICATE_ERR', res?.errors)
                    }

                    return res.payload
                })
                .catch((err) => {
                    throw new OxidAuthError('AUTHENTICATE_ERR', err)
                })

            return redirect_url
        }
}
