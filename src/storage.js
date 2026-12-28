import { OxidAuthError } from './errors.js'

export const JWT_KEY = 'OXIDAUTH_JWT'
export const LEGACY_TOKEN_KEY = 'OXIDAUTH_TOKEN'
export const REFRESH_TOKEN_KEY = 'OXIDAUTH_REFRESH_TOKEN'
export const PUBLIC_KEYS_KEY = 'OXIDAUTH_PUBLIC_KEYS'
export const LEGACY_MUTEX_KEY = 'OXIDAUTH_MUTEX_KEY'

// Mirrors the Rust wasm client's `StateKey` enum: the session storage keys,
// addressed by variant name.
export const StateKey = Object.freeze({
    Jwt: JWT_KEY,
    RefreshToken: REFRESH_TOKEN_KEY,
    PublicKeys: PUBLIC_KEYS_KEY,
})

export class LocalStorage {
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
            await Promise.all([
                this.remove(JWT_KEY),
                this.remove(LEGACY_TOKEN_KEY),
                this.remove(REFRESH_TOKEN_KEY),
                this.remove(PUBLIC_KEYS_KEY),
                this.remove(LEGACY_MUTEX_KEY),
            ])
        } catch (err) {
            throw new OxidAuthError('STORAGE_RESET_ERR', err)
        }
    }
}
