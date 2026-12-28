import test from 'node:test'
import assert from 'node:assert/strict'
import * as jose from 'jose'

import { OxidAuthClient } from '../index.js'

class MemoryStorage {
    constructor(initial = {}) {
        this.map = new Map(Object.entries(initial))
    }

    async get(key) {
        const raw = this.map.get(key)

        if (raw === undefined) {
            return undefined
        }

        try {
            return JSON.parse(raw)
        } catch (_) {
            return undefined
        }
    }

    async set(key, value) {
        this.map.set(key, JSON.stringify(value))
    }

    async remove(key) {
        this.map.delete(key)
    }

    async reset() {
        this.map.clear()
    }
}

const { publicKey, privateKey } = await jose.generateKeyPair('RS256', {
    extractable: true,
})
const publicPem = await jose.exportSPKI(publicKey)

async function signJwt(payload = {}, options = {}) {
    const expiresIn = options.expiresIn ?? 300
    const exp = Math.floor(Date.now() / 1000) + expiresIn
    const jwt = new jose.SignJWT(payload)
        .setProtectedHeader({ alg: 'RS256', ...(options.header ?? {}) })
        .setExpirationTime(exp)

    return await jwt.sign(privateKey)
}

function setup(handler, opts = {}) {
    const storage = new MemoryStorage()
    const originalFetch = globalThis.fetch

    globalThis.fetch = async (url, init = {}) => {
        const request = {
            url: String(url),
            method: init.method ?? 'GET',
            headers: init.headers ?? {},
            body: init.body === undefined ? undefined : JSON.parse(init.body),
        }

        const envelope = await handler(request)

        return {
            json: async () => envelope,
        }
    }

    const client = new OxidAuthClient('https://auth.test/', {
        storage,
        auto_refresh: false,
        ...opts,
    })

    return {
        client,
        storage,
        restore: () => {
            globalThis.fetch = originalFetch
        },
    }
}

function keysEnvelope() {
    return {
        success: true,
        payload: {
            public_keys: [
                {
                    id: 'key-1',
                    public_key: publicPem,
                    created_at: new Date().toISOString(),
                    updated_at: new Date().toISOString(),
                },
            ],
        },
    }
}

function authEnvelope(jwt, refreshToken = '11111111-1111-1111-1111-111111111111') {
    return {
        success: true,
        payload: {
            jwt,
            refresh_token: refreshToken,
            user_id: '22222222-2222-2222-2222-222222222222',
        },
    }
}

// Pins the public return-shape contract documented in the README's
// "Porting from the Rust client" section: exact Rust shapes everywhere
// except the session transitions, which return the raw JWT as a truthy
// superset of Rust's `bool`.

test('session transitions return the raw JWT string (truthy superset of Rust bool)', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const pending = await signJwt({ sub: 'user-1' })
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.endsWith('/api/v1/totp/validate')) {
            return authEnvelope(jwt, '55555555-5555-5555-5555-555555555555')
        }

        if (req.url.endsWith('/api/v1/refresh_tokens')) {
            return authEnvelope(jwt, '66666666-6666-6666-6666-666666666666')
        }

        return authEnvelope(jwt)
    })

    try {
        for (const [label, call] of [
            ['authenticate', () => client.authenticate('ck', 'ada', 'secret')],
        ]) {
            const result = await call()

            assert.equal(typeof result, 'string', label)
            assert.equal(result, jwt, label)
            assert.ok(result, `${label} must be truthy so Rust's bool check ports`)
        }

        await storage.set('OXIDAUTH_JWT', pending)

        assert.equal(await client.validateTOTP('ck', '123456'), jwt)
        assert.equal(await client.refresh(), jwt)
        assert.equal(
            await client.adoptRefreshToken('77777777-7777-7777-7777-777777777777'),
            jwt,
        )
    } finally {
        restore()
    }
})

test('register returns the RegisterRes payload without installing a session', async () => {
    const { client, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/auth/register')) {
            return {
                success: true,
                payload: { jwt: 'rj', refresh_token: 'rt', user_id: 'u1' },
            }
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        const result = await client.register('ck', { username: 'ada', password: 'p' })

        assert.deepEqual(result, { jwt: 'rj', refresh_token: 'rt', user_id: 'u1' })
        assert.equal(await client.getToken(), undefined)
        assert.equal(await client.getRefreshToken(), undefined)
    } finally {
        restore()
    }
})

test('token accessors and logout return Rust-exact shapes', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return authEnvelope(jwt)
    })

    try {
        await client.authenticate('ck', 'ada', 'secret')

        assert.equal(typeof (await client.getJwt()), 'string')

        const claims = await client.getJwtDecoded()

        assert.equal(typeof claims, 'object')
        assert.equal(claims.sub, 'user-1')
        assert.equal(typeof claims.exp, 'number')

        assert.equal(await client.logout(), undefined)
    } finally {
        restore()
    }
})

test('can returns the wire boolean', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.includes('/api/v1/can/')) {
            return { success: true, payload: true }
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)

        assert.equal(await client.can('oxidauth:users:read'), true)
        assert.equal(await client.checkPermission('oxidauth:users:read'), true)
    } finally {
        restore()
    }
})

test('wrappers return payloads; raw methods return Rust-exact payload/envelope shapes', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.endsWith('/api/v1/auth/register')) {
            return { success: true, payload: { jwt: 'rj', refresh_token: 'rt' } }
        }

        if (req.url.endsWith('/api/v1/refresh_tokens')) {
            return { success: true, payload: { jwt: 'ej', refresh_token: 'et' } }
        }

        if (req.url.includes('/forgot_password')) {
            return { success: true, payload: { sent: true } }
        }

        if (req.url.includes('/update_password')) {
            return { success: true, payload: { updated: true } }
        }

        if (req.url.includes('/oauth2/redirect')) {
            return { success: true, payload: { redirect_url: 'https://idp.test' } }
        }

        return { success: true, payload: { user: { id: 'u1' } } }
    })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)

        assert.deepEqual(await client.findUserById('u1'), { user: { id: 'u1' } })

        const requestEnvelope = await client.request('GET', '/users')
        assert.equal(requestEnvelope.success, true)
        assert.deepEqual(requestEnvelope.payload, { user: { id: 'u1' } })

        const envelope = await client.requestRaw('GET', '/users')

        assert.equal(envelope.success, true)
        assert.deepEqual(envelope.payload, { user: { id: 'u1' } })

        assert.deepEqual(await client.registerRaw({ client_key: 'ck', params: {} }), {
            jwt: 'rj',
            refresh_token: 'rt',
        })
        assert.deepEqual(await client.exchangeRefreshToken({ refresh_token: 'rt' }), {
            jwt: 'ej',
            refresh_token: 'et',
        })
        assert.deepEqual(await client.forgotPasswordRaw({ client_key: 'ck', username: 'u1' }), {
            success: true,
            payload: { sent: true },
        })
        assert.deepEqual(await client.updatePasswordRaw({ code: 'c' }), {
            success: true,
            payload: { updated: true },
        })
        assert.deepEqual(await client.oauth2RedirectRaw('ck', 'a@b.c'), {
            success: true,
            payload: { redirect_url: 'https://idp.test' },
        })

        // raw methods must not install a session
        assert.equal(await client.getToken(), jwt)
    } finally {
        restore()
    }
})
