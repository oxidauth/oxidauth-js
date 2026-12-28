import test from 'node:test'
import assert from 'node:assert/strict'
import * as jose from 'jose'

import { OxidAuthClient, OxidAuthError } from '../index.js'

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

const { publicKey: otherPublicKey, privateKey: otherPrivateKey } =
    await jose.generateKeyPair('RS256', { extractable: true })
const otherPublicPem = await jose.exportSPKI(otherPublicKey)

async function signJwt(payload = {}, options = {}) {
    const expiresIn = options.expiresIn ?? 300
    const exp = Math.floor(Date.now() / 1000) + expiresIn
    const jwt = new jose.SignJWT(payload)
        .setProtectedHeader({ alg: 'RS256', ...(options.header ?? {}) })
        .setExpirationTime(exp)

    return await jwt.sign(options.privateKey ?? privateKey)
}

function setup(handler, opts = {}) {
    const storage = new MemoryStorage()
    const requests = []
    const originalFetch = globalThis.fetch

    globalThis.fetch = async (url, init = {}) => {
        const request = {
            url: String(url),
            method: init.method ?? 'GET',
            headers: init.headers ?? {},
            body: init.body === undefined ? undefined : JSON.parse(init.body),
        }

        requests.push(request)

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
        requests,
        restore: () => {
            globalThis.fetch = originalFetch
        },
    }
}

function keysEnvelope(keys = [publicPem]) {
    return {
        success: true,
        payload: {
            public_keys: keys.map((public_key, index) => ({
                id: `key-${index}`,
                public_key,
                created_at: new Date().toISOString(),
                updated_at: new Date().toISOString(),
            })),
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

test('authenticate stores and verifies the session', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.endsWith('/api/v1/auth/authenticate')) {
            return authEnvelope(jwt)
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        const result = await client.authenticate('client-key', 'ada', 'secret')

        assert.equal(result, jwt)
        assert.equal(await client.getToken(), jwt)
        assert.equal(await client.getRefreshToken(), '11111111-1111-1111-1111-111111111111')
        assert.equal(storage.map.get('OXIDAUTH_JWT'), JSON.stringify(jwt))
        assert.equal(requests.length, 2)
        assert.equal(requests[0].url, 'https://auth.test/api/v1/public_keys')
        assert.equal(requests[1].url, 'https://auth.test/api/v1/auth/authenticate')
        assert.deepEqual(requests[1].body, {
            client_key: 'client-key',
            params: { username: 'ada', password: 'secret' },
        })
    } finally {
        restore()
    }
})

test('a warm keyset serves a second login without refetching when caching is enabled', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return authEnvelope(jwt)
    }, { keyset_max_age_secs: 300 })

    try {
        await client.authenticate('client-key', 'ada', 'secret')
        await client.authenticate('client-key', 'ada', 'secret')

        const keyRequests = requests.filter((req) => req.url.endsWith('/api/v1/public_keys'))
        assert.equal(keyRequests.length, 1)
    } finally {
        restore()
    }
})

test('the default keyset is cached for 5 minutes, matching Rust DEFAULT_KEYSET_MAX_AGE', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return authEnvelope(jwt)
    })

    try {
        await client.authenticate('client-key', 'ada', 'secret')
        await client.authenticate('client-key', 'ada', 'secret')

        const keyRequests = requests.filter((req) => req.url.endsWith('/api/v1/public_keys'))
        assert.equal(keyRequests.length, 1)
    } finally {
        restore()
    }
})

test('a stored keyset is ignored when keyset caching is off', async () => {
    const jwt = await signJwt({ sub: 'user-1' }, { privateKey: otherPrivateKey })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope([otherPublicPem])
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    }, { keyset_max_age_secs: 0 })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)
        await storage.set('OXIDAUTH_PUBLIC_KEYS', {
            keys: [{ public_key: publicPem }],
            fetched_at: Date.now(),
        })

        const result = await client.fetchValidJWT()

        assert.equal(result, jwt)
        assert.equal(requests.length, 1)
        assert.equal(requests[0].url, 'https://auth.test/api/v1/public_keys')
    } finally {
        restore()
    }
})

test('an expired token triggers refresh via fetchValidJWT', async () => {
    const oldJwt = await signJwt({ sub: 'user-1' }, { expiresIn: -10 })
    const newJwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.endsWith('/api/v1/refresh_tokens')) {
            return authEnvelope(newJwt, '33333333-3333-3333-3333-333333333333')
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        await storage.set('OXIDAUTH_JWT', oldJwt)
        await storage.set('OXIDAUTH_REFRESH_TOKEN', '11111111-1111-1111-1111-111111111111')

        const result = await client.fetchValidJWT()

        assert.equal(result, newJwt)
        assert.equal(await client.getRefreshToken(), '33333333-3333-3333-3333-333333333333')
        assert.equal(requests.filter((req) => req.url.endsWith('/refresh_tokens')).length, 1)
    } finally {
        restore()
    }
})

test('concurrent expiry refreshes exactly once', async () => {
    const oldJwt = await signJwt({ sub: 'user-1' }, { expiresIn: -10 })
    const newJwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup(async (req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.endsWith('/api/v1/refresh_tokens')) {
            await new Promise((resolve) => setTimeout(resolve, 20))
            return authEnvelope(newJwt, '44444444-4444-4444-4444-444444444444')
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        await storage.set('OXIDAUTH_JWT', oldJwt)
        await storage.set('OXIDAUTH_REFRESH_TOKEN', '11111111-1111-1111-1111-111111111111')

        const results = await Promise.all([
            client.fetchValidJWT(),
            client.fetchValidJWT(),
            client.fetchValidJWT(),
        ])

        assert.deepEqual(results, [newJwt, newJwt, newJwt])
        assert.equal(requests.filter((req) => req.url.endsWith('/refresh_tokens')).length, 1)
    } finally {
        restore()
    }
})

test('empty keyset is rejected before authenticate', async () => {
    const { client, requests, restore } = setup(() => keysEnvelope([]))

    try {
        await assert.rejects(
            () => client.authenticate('client-key', 'ada', 'secret'),
            (err) => err instanceof OxidAuthError && err.type === 'EMPTY_PUBLIC_KEYS',
        )
        assert.equal(requests.length, 1)
    } finally {
        restore()
    }
})

test('a foreign-key jwt is rejected and not stored', async () => {
    const jwt = await signJwt({ sub: 'user-1' }, { privateKey: otherPrivateKey })
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return authEnvelope(jwt)
    })

    try {
        await assert.rejects(
            () => client.authenticate('client-key', 'ada', 'secret'),
            (err) => err instanceof OxidAuthError && err.type === 'TOKEN_NOT_VALID',
        )
        assert.equal(storage.map.has('OXIDAUTH_JWT'), false)
    } finally {
        restore()
    }
})

test('credential tokens are rejected as session tokens', async () => {
    const jwt = await signJwt(
        { sub: 'user-1', aud: 'oxidauth:credential' },
        { header: { typ: 'oxidauth+credential' } },
    )
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return authEnvelope(jwt)
    })

    try {
        await assert.rejects(
            () => client.authenticate('client-key', 'ada', 'secret'),
            (err) => err instanceof OxidAuthError && err.type === 'TOKEN_NOT_VALID',
        )
        assert.equal(storage.map.has('OXIDAUTH_JWT'), false)
    } finally {
        restore()
    }
})

test('validateTOTP replaces the pending session', async () => {
    const pendingJwt = await signJwt({ sub: 'user-1' })
    const fullJwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.endsWith('/api/v1/totp/validate')) {
            return authEnvelope(fullJwt, '55555555-5555-5555-5555-555555555555')
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        await storage.set('OXIDAUTH_JWT', pendingJwt)

        const result = await client.validateTOTP('client-key', '123456')

        assert.equal(result, fullJwt)
        assert.equal(await client.getToken(), fullJwt)
        assert.equal(requests[1].headers.Authorization, `Bearer ${pendingJwt}`)
        assert.deepEqual(requests[1].body, { code: '123456', client_key: 'client-key' })
    } finally {
        restore()
    }
})

test('a refused TOTP code leaves the pending session intact', async () => {
    const pendingJwt = await signJwt({ sub: 'user-1' })
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return {
            success: false,
            errors: [{ name: 'BoxedError', display: 'totp code mismatch' }],
        }
    })

    try {
        await storage.set('OXIDAUTH_JWT', pendingJwt)

        await assert.rejects(
            () => client.validateTOTP('client-key', '000000'),
            (err) => err instanceof OxidAuthError && err.type === 'AUTHENTICATE_ERR',
        )
        assert.equal(await client.getToken(), pendingJwt)
    } finally {
        restore()
    }
})

test('logout drops the session and disarms the timer', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return authEnvelope(jwt)
    })

    try {
        await client.authenticate('client-key', 'ada', 'secret')
        await client.logout()

        assert.equal(await client.getToken(), undefined)
        assert.equal(await client.getRefreshToken(), undefined)
        assert.equal(storage.map.size, 0)
    } finally {
        restore()
    }
})

test('legacy OXIDAUTH_TOKEN is migrated to OXIDAUTH_JWT', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, restore } = setup(() => keysEnvelope())

    try {
        await storage.set('OXIDAUTH_TOKEN', jwt)

        assert.equal(await client.getToken(), jwt)
        assert.equal(storage.map.get('OXIDAUTH_JWT'), JSON.stringify(jwt))
        assert.equal(storage.map.has('OXIDAUTH_TOKEN'), false)
    } finally {
        restore()
    }
})

test('keyset ttl is measured in seconds', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    }, { keyset_max_age_secs: 1 })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)
        await storage.set('OXIDAUTH_PUBLIC_KEYS', {
            keys: [{ public_key: publicPem }],
            fetched_at: Date.now() - 1500,
        })

        await client.fetchValidJWT()

        assert.equal(requests.length, 1)
    } finally {
        restore()
    }
})

test('can sends the bearer and returns the payload boolean', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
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

        const result = await client.can('oxidauth:users:read')

        assert.equal(result, true)
        assert.equal(requests[1].headers.Authorization, `Bearer ${jwt}`)
    } finally {
        restore()
    }
})

test('entity wrappers mirror the wire contract', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return { success: true, payload: { ok: true } }
    })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)

        await client.createUser({ username: 'ada' })
        await client.createPermission('oxidauth:users:read')
        await client.deleteInvitation('inv-1')

        assert.deepEqual(requests[1].body, { user: { username: 'ada' } })
        assert.equal(
            requests[2].url,
            'https://auth.test/api/v1/permissions/oxidauth%3Ausers%3Aread',
        )
        assert.deepEqual(requests[3].body, { invitation: { id: 'inv-1' } })
    } finally {
        restore()
    }
})

test('auto refresh rotates the token before expiry', async () => {
    const jwt = await signJwt({ sub: 'user-1' }, { expiresIn: 2 })
    const newJwt = await signJwt({ sub: 'user-1' })
    const { client, restore } = setup(
        (req) => {
            if (req.url.endsWith('/api/v1/public_keys')) {
                return keysEnvelope()
            }

            if (req.url.endsWith('/api/v1/refresh_tokens')) {
                return authEnvelope(newJwt, '66666666-6666-6666-6666-666666666666')
            }

            if (req.url.endsWith('/api/v1/auth/authenticate')) {
                return authEnvelope(jwt)
            }

            throw new Error(`unexpected ${req.method} ${req.url}`)
        },
        { auto_refresh: true, refresh_buffer_secs: 0.5 },
    )

    try {
        await client.authenticate('client-key', 'ada', 'secret')

        const deadline = Date.now() + 3000

        while (Date.now() < deadline && (await client.getToken()) !== newJwt) {
            await new Promise((resolve) => setTimeout(resolve, 50))
        }

        assert.equal(await client.getToken(), newJwt)
    } finally {
        restore()
    }
})

test('auto refresh does not arm a timer when the lead is not positive', async () => {
    const jwt = await signJwt({ sub: 'user-1' }, { expiresIn: 1 })
    const { client, requests, restore } = setup(
        (req) => {
            if (req.url.endsWith('/api/v1/public_keys')) {
                return keysEnvelope()
            }

            if (req.url.endsWith('/api/v1/auth/authenticate')) {
                return authEnvelope(jwt)
            }

            throw new Error(`unexpected ${req.method} ${req.url}`)
        },
        { auto_refresh: true, refresh_buffer_secs: 5 },
    )

    try {
        await client.authenticate('client-key', 'ada', 'secret')

        assert.equal(client._autoRefreshTimer, null)

        await new Promise((resolve) => setTimeout(resolve, 50))

        assert.equal(
            requests.filter((req) => req.url.endsWith('/refresh_tokens')).length,
            0,
        )
    } finally {
        restore()
    }
})

test('authenticate rejects a base64-encoded keyset', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const base64Pem = Buffer.from(publicPem).toString('base64')
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope([base64Pem])
        }

        return authEnvelope(jwt)
    })

    try {
        await assert.rejects(
            () => client.authenticate('client-key', 'ada', 'secret'),
            (err) => err instanceof OxidAuthError && err.type === 'TOKEN_NOT_VALID',
        )
        assert.equal(storage.map.has('OXIDAUTH_JWT'), false)
    } finally {
        restore()
    }
})

test('a keyset failure fails the refresh before the token is spent', async () => {
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return { success: false, errors: ['keyset unavailable'] }
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        await storage.set('OXIDAUTH_REFRESH_TOKEN', '11111111-1111-1111-1111-111111111111')

        await assert.rejects(
            () => client.refresh(),
            (err) =>
                err instanceof OxidAuthError &&
                err.type === 'FETCH_PUBLIC_KEYS_ERR' &&
                err.kind === 'Other' &&
                err.reason === 'failed to deserialize public keys',
        )
        assert.equal(requests.filter((req) => req.url.endsWith('/refresh_tokens')).length, 0)
        assert.equal(await client.getRefreshToken(), '11111111-1111-1111-1111-111111111111')
    } finally {
        restore()
    }
})

test('refresh accepts a base64-encoded keyset', async () => {
    const newJwt = await signJwt({ sub: 'user-1' })
    const base64Pem = Buffer.from(publicPem).toString('base64')
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope([base64Pem])
        }

        if (req.url.endsWith('/api/v1/refresh_tokens')) {
            return authEnvelope(newJwt, '33333333-3333-3333-3333-333333333333')
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        await storage.set('OXIDAUTH_REFRESH_TOKEN', '11111111-1111-1111-1111-111111111111')

        const jwt = await client.refresh()

        assert.equal(jwt, newJwt)
        assert.equal(await client.getToken(), newJwt)
    } finally {
        restore()
    }
})

test('request and requestRaw both return the envelope', async () => {
    const envelope = { success: true, payload: { users: [] } }
    const { client, restore } = setup(() => envelope)

    try {
        assert.equal(await client.requestRaw('GET', '/users'), envelope)
        assert.equal(await client.request('GET', '/users'), envelope)
    } finally {
        restore()
    }
})

test('public verbs return envelopes', async () => {
    const { client, requests, restore } = setup((req) => ({
        success: true,
        payload: { seen: `${req.method} ${req.url}` },
    }))

    try {
        const got = await client.get('/users', { page: 2 })
        const posted = await client.post('/roles', { role: { name: 'admin' } })
        const updated = await client.put('/roles/r1', { role: { name: 'x' } })
        const removed = await client.delete('/roles/r1')

        assert.equal(got.success, true)
        assert.equal(got.payload.seen, 'GET https://auth.test/api/v1/users?page=2')
        assert.equal(posted.payload.seen, 'POST https://auth.test/api/v1/roles')
        assert.deepEqual(requests[1].body, { role: { name: 'admin' } })
        assert.equal(updated.payload.seen, 'PUT https://auth.test/api/v1/roles/r1')
        assert.equal(removed.payload.seen, 'DELETE https://auth.test/api/v1/roles/r1')
    } finally {
        restore()
    }
})

test('list wrappers ignore params, matching the Rust client', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return { success: true, payload: { ok: true } }
    })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)

        await client.listAllUsers({ page: 2, per_page: 10 })
        await client.listAllAuthorities({ page: 2 })
        await client.listAllRoles({ page: 2 })
        await client.listAllPermissions({ page: 2 })

        const listUrls = requests
            .filter((req) => !req.url.endsWith('/api/v1/public_keys'))
            .map((req) => req.url)

        assert.deepEqual(listUrls, [
            'https://auth.test/api/v1/users',
            'https://auth.test/api/v1/authorities',
            'https://auth.test/api/v1/roles',
            'https://auth.test/api/v1/permissions',
        ])
    } finally {
        restore()
    }
})

test('a success envelope with a null payload raises EMPTY_PAYLOAD', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.includes('/api/v1/users/')) {
            return { success: true, payload: null }
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)

        await assert.rejects(
            () => client.findUserById('u1'),
            (err) =>
                err instanceof OxidAuthError &&
                err.type === 'EMPTY_PAYLOAD' &&
                err.kind === 'EmptyPayload' &&
                err.resource === 'user' &&
                err.method === 'find_user_by_id',
        )
    } finally {
        restore()
    }
})

test('hosts are normalized to their origin', async () => {
    const originalFetch = globalThis.fetch
    const requests = []

    globalThis.fetch = async (url, init = {}) => {
        requests.push({ url: String(url), method: init.method ?? 'GET' })

        return { json: async () => ({ success: true, payload: {} }) }
    }

    try {
        const client = new OxidAuthClient('https://auth.test/deep/path?x=1#frag', {
            storage: new MemoryStorage(),
            auto_refresh: false,
        })

        await client.get('/users')

        assert.equal(requests[0].url, 'https://auth.test/api/v1/users')
    } finally {
        globalThis.fetch = originalFetch
    }
})

test('an unparseable host is rejected', () => {
    assert.throws(
        () => new OxidAuthClient('not a host'),
        (err) => err instanceof OxidAuthError && err.type === 'INVALID_HOST',
    )
})

test('builder options return the client and update opts', () => {
    const client = new OxidAuthClient('https://auth.test', {
        storage: new MemoryStorage(),
        auto_refresh: false,
    })

    assert.equal(client.withRefreshBuffer(30), client)
    assert.equal(client._opts.refresh_buffer_secs, 30)
    assert.equal(client.withKeysetMaxAge(60), client)
    assert.equal(client._opts.keyset_max_age_secs, 60)
})

test('errors carry the Rust ClientErrorKind taxonomy', async () => {
    const foreignJwt = await signJwt({ sub: 'user-1' }, { privateKey: otherPrivateKey })
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.endsWith('/api/v1/auth/authenticate')) {
            return authEnvelope(foreignJwt)
        }

        if (req.url.endsWith('/api/v1/users')) {
            return { success: false, errors: ['nope'] }
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        // verification failure -> Other("failed to validate jwt")
        await assert.rejects(
            () => client.authenticate('client-key', 'ada', 'secret'),
            (err) =>
                err.type === 'TOKEN_NOT_VALID' &&
                err.kind === 'Other' &&
                err.reason === 'failed to validate jwt',
        )

        // refresh without a token -> Other("can't refresh -- no refresh token found")
        await assert.rejects(
            () => client.refresh(),
            (err) =>
                err.type === 'NO_REFRESH_TOKEN_FOR_EXCHANGE' &&
                err.kind === 'Other' &&
                err.reason === "can't refresh -- no refresh token found",
        )

        // envelope failure on a wrapper -> APIResponseError
        await storage.set('OXIDAUTH_JWT', await signJwt({ sub: 'user-1' }))

        await assert.rejects(
            () => client.listAllUsers(),
            (err) => err.type === 'REQUEST_ERR' && err.kind === 'APIResponseError',
        )
    } finally {
        restore()
    }
})

test('validateToken refreshes on verification failure even without a refresh token', async () => {
    const foreignJwt = await signJwt({ sub: 'user-1' }, { privateKey: otherPrivateKey })
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        await storage.set('OXIDAUTH_JWT', foreignJwt)

        await assert.rejects(
            () => client.fetchValidJWT(),
            (err) =>
                err.type === 'NO_REFRESH_TOKEN_FOR_EXCHANGE' &&
                err.kind === 'Other' &&
                err.reason === "can't refresh -- no refresh token found",
        )
    } finally {
        restore()
    }
})

test('clearState clears the session like clearToken', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, restore } = setup(() => keysEnvelope())

    try {
        await storage.set('OXIDAUTH_JWT', jwt)
        await storage.set('OXIDAUTH_REFRESH_TOKEN', 'r')
        await client.getToken()

        await client.clearState()

        assert.equal(await client.getToken(), undefined)
        assert.equal(storage.map.size, 0)
    } finally {
        restore()
    }
})

test('opaque-origin hosts are rejected', () => {
    assert.throws(
        () => new OxidAuthClient('mailto:foo@example.com'),
        (err) => err instanceof OxidAuthError && err.type === 'INVALID_HOST',
    )
})

test('logout waits for an in-flight refresh and clears the session', async () => {
    const oldJwt = await signJwt({ sub: 'user-1' }, { expiresIn: -10 })
    const newJwt = await signJwt({ sub: 'user-1' })
    const { client, storage, restore } = setup(async (req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.endsWith('/api/v1/refresh_tokens')) {
            await new Promise((resolve) => setTimeout(resolve, 20))
            return authEnvelope(newJwt, '44444444-4444-4444-4444-444444444444')
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        await storage.set('OXIDAUTH_JWT', oldJwt)
        await storage.set('OXIDAUTH_REFRESH_TOKEN', '11111111-1111-1111-1111-111111111111')

        const inFlight = client.refresh()
        await client.logout()
        await inFlight

        assert.equal(await client.getToken(), undefined)
        assert.equal(await client.getRefreshToken(), undefined)
        assert.equal(storage.map.size, 0)
    } finally {
        restore()
    }
})

test('adoptRefreshToken waits for an in-flight refresh and adopts the new token', async () => {
    const oldJwt = await signJwt({ sub: 'old' }, { expiresIn: -10 })
    const staleJwt = await signJwt({ sub: 'stale' })
    const adoptedJwt = await signJwt({ sub: 'adopted' })
    let refreshCalls = 0
    const { client, storage, restore } = setup(async (req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.endsWith('/api/v1/refresh_tokens')) {
            refreshCalls += 1

            if (refreshCalls === 1) {
                await new Promise((resolve) => setTimeout(resolve, 20))
                return authEnvelope(staleJwt, '22222222-2222-2222-2222-222222222222')
            }

            return authEnvelope(adoptedJwt, '33333333-3333-3333-3333-333333333333')
        }

        throw new Error(`unexpected ${req.method} ${req.url}`)
    })

    try {
        await storage.set('OXIDAUTH_JWT', oldJwt)
        await storage.set('OXIDAUTH_REFRESH_TOKEN', '11111111-1111-1111-1111-111111111111')

        const inFlight = client.refresh()
        const adopted = await client.adoptRefreshToken('99999999-9999-9999-9999-999999999999')
        await inFlight

        assert.equal(adopted, adoptedJwt)
        assert.equal(await client.getToken(), adoptedJwt)
        assert.equal(await client.getRefreshToken(), '33333333-3333-3333-3333-333333333333')
        assert.equal(refreshCalls, 2)
    } finally {
        restore()
    }
})

test('a keyset transport failure maps to FETCH_PUBLIC_KEYS_ERR', async () => {
    const originalFetch = globalThis.fetch
    globalThis.fetch = async () => {
        throw new Error('offline')
    }

    try {
        const client = new OxidAuthClient('https://auth.test', {
            storage: new MemoryStorage(),
            auto_refresh: false,
        })

        await assert.rejects(
            () => client.fetchPublicKeys(),
            (err) =>
                err instanceof OxidAuthError &&
                err.type === 'FETCH_PUBLIC_KEYS_ERR' &&
                err.reason === 'unable to fetch public keys',
        )
    } finally {
        globalThis.fetch = originalFetch
    }
})

test('a keyset parse failure maps to FETCH_PUBLIC_KEYS_ERR', async () => {
    const originalFetch = globalThis.fetch
    globalThis.fetch = async () => ({
        json: async () => {
            throw new Error('not json')
        },
    })

    try {
        const client = new OxidAuthClient('https://auth.test', {
            storage: new MemoryStorage(),
            auto_refresh: false,
        })

        await assert.rejects(
            () => client.fetchPublicKeys(),
            (err) =>
                err instanceof OxidAuthError &&
                err.type === 'FETCH_PUBLIC_KEYS_ERR' &&
                err.reason === 'unable to deserialize public keys',
        )
    } finally {
        globalThis.fetch = originalFetch
    }
})

test('authenticateWithCredential exchanges the credential for a session (#125)', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.endsWith('/api/v1/auth/authenticate')) {
            return authEnvelope(jwt)
        }

        return { success: true, payload: {} }
    })

    try {
        const result = await client.authenticateWithCredential('client-key', 'machine-jwt')

        assert.equal(result, jwt)
        assert.deepEqual(requests[1].body, {
            client_key: 'client-key',
            params: { credential: 'machine-jwt' },
        })
        assert.equal(await storage.get('OXIDAUTH_JWT'), jwt)
        assert.equal(
            await storage.get('OXIDAUTH_REFRESH_TOKEN'),
            '11111111-1111-1111-1111-111111111111',
        )
    } finally {
        restore()
    }
})

test('mintCredential rides the ids in path and body and returns the credential', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return { success: true, payload: { credential: 'machine-jwt' } }
    })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)

        const result = await client.mintCredential('u1', 'a1', 3600)

        assert.deepEqual(result, { credential: 'machine-jwt' })
        assert.equal(requests[1].method, 'POST')
        assert.equal(requests[1].url, 'https://auth.test/api/v1/users/u1/authorities/a1/credential')
        assert.deepEqual(requests[1].body, { user_id: 'u1', authority_id: 'a1', expires_in: 3600 })
    } finally {
        restore()
    }
})

test('revokeCredential posts the revoke route with no body', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return { success: true, payload: { user_authority: { user_id: 'u1' } } }
    })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)

        const result = await client.revokeCredential({ user_id: 'u1', authority_id: 'a1' })

        assert.deepEqual(result, { user_authority: { user_id: 'u1' } })
        assert.equal(requests[1].method, 'POST')
        assert.equal(
            requests[1].url,
            'https://auth.test/api/v1/users/u1/authorities/a1/credential/revoke',
        )
        assert.equal(requests[1].body, undefined)
    } finally {
        restore()
    }
})

test('listAllInvitations serializes pagination into the query string', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return {
            success: true,
            payload: { invitations: [], pagination: { page: 2, per_page: 50, total_pages: 1 } },
        }
    })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)

        const result = await client.listAllInvitations({ page: 2, per_page: 50 })

        assert.deepEqual(result.pagination, { page: 2, per_page: 50, total_pages: 1 })
        assert.equal(requests[1].method, 'GET')
        assert.equal(requests[1].url, 'https://auth.test/api/v1/invitations?page=2&per_page=50')
        assert.equal(requests[1].body, undefined)
    } finally {
        restore()
    }
})

test('a rejected token re-fetches the keyset once and retries (#115)', async () => {
    // The session is signed with the rotated key; the warmed cache only
    // knows the old one. Verification must re-fetch once and succeed on the
    // fresh keyset — and the fresh keyset must be what stays cached.
    const jwt = await signJwt({ sub: 'user-1' }, { privateKey: otherPrivateKey })
    let keysServed = 0

    const { client, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            keysServed += 1

            return keysServed === 1 ? keysEnvelope() : keysEnvelope([otherPublicPem])
        }

        if (req.url.endsWith('/api/v1/auth/authenticate')) {
            return authEnvelope(jwt)
        }

        return { success: true, payload: {} }
    })

    try {
        await client.getPublicKeys()

        const result = await client.authenticate('client-key', 'ada', 'secret')

        assert.equal(result, jwt)
        assert.equal(keysServed, 2)

        const cached = client._keyset.keys.map((k) => k.public_key)
        assert.deepEqual(cached, [otherPublicPem])
    } finally {
        restore()
    }
})
