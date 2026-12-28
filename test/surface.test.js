import test from 'node:test'
import assert from 'node:assert/strict'
import * as jose from 'jose'

import { OxidAuthClient, OxidAuthError, StateKey } from '../index.js'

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

function sessionEnvelope(jwt, refreshToken = '11111111-1111-1111-1111-111111111111') {
    return {
        success: true,
        payload: {
            jwt,
            refresh_token: refreshToken,
            user_id: '22222222-2222-2222-2222-222222222222',
        },
    }
}

test('register returns the payload without installing a session', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return sessionEnvelope(jwt)
    })

    try {
        const result = await client.register('client-key', { username: 'ada', password: 'secret' })

        assert.deepEqual(result, {
            jwt,
            refresh_token: '11111111-1111-1111-1111-111111111111',
            user_id: '22222222-2222-2222-2222-222222222222',
        })
        assert.equal(await client.getToken(), undefined)
        assert.equal(requests.length, 1)
        assert.equal(requests[0].url, 'https://auth.test/api/v1/auth/register')
        assert.deepEqual(requests[0].body, {
            client_key: 'client-key',
            params: { username: 'ada', password: 'secret' },
        })
    } finally {
        restore()
    }
})

test('password recovery and oauth2 redirect routes', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.endsWith('/api/v1/auth/oauth2/redirect')) {
            return { success: true, payload: { redirect_url: 'https://idp.test' } }
        }

        return { success: true, payload: {} }
    })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)

        const forgot = await client.forgotPassword('ck-1', 'user-1')
        await client.updatePassword({
            code: 'CODE',
            username: 'ada',
            client_key: 'client-key',
            password: 'new',
            password_conf: 'new',
        })
        const redirect = await client.oauth2Redirect('client-key', 'ada@example.com')

        assert.deepEqual(forgot, { success: true, payload: {} })
        assert.equal(redirect, 'https://idp.test')
        assert.equal(requests[1].headers.Authorization, `Bearer ${jwt}`)
        assert.deepEqual(requests[1].body, { client_key: 'ck-1', username: 'user-1' })
        assert.deepEqual(requests[2].body, {
            code: 'CODE',
            username: 'ada',
            client_key: 'client-key',
            password: 'new',
            password_conf: 'new',
        })
        assert.deepEqual(requests[3].body, {
            client_key: 'client-key',
            email: 'ada@example.com',
        })
    } finally {
        restore()
    }
})

test('forgotPassword returns a payloadless success envelope without throwing', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return { success: true }
    })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)

        const result = await client.forgotPassword({ client_key: 'ck', username: 'user-1' })

        assert.deepEqual(result, { success: true })
    } finally {
        restore()
    }
})

test('adoptRefreshToken clears the old session and exchanges the token', async () => {
    const oldJwt = await signJwt({ sub: 'old' })
    const newJwt = await signJwt({ sub: 'new' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return sessionEnvelope(newJwt, '33333333-3333-3333-3333-333333333333')
    })

    try {
        await storage.set('OXIDAUTH_JWT', oldJwt)
        await storage.set('OXIDAUTH_REFRESH_TOKEN', 'old-refresh')

        const result = await client.adoptRefreshToken('adopted-refresh')

        assert.equal(result, newJwt)
        assert.equal(await client.getToken(), newJwt)
        assert.equal(await client.getRefreshToken(), '33333333-3333-3333-3333-333333333333')
        const refreshRequest = requests.find((req) => req.url.endsWith('/refresh_tokens'))
        assert.deepEqual(refreshRequest.body, { refresh_token: 'adopted-refresh' })
    } finally {
        restore()
    }
})

test('authority builders preserve the legacy surface', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        if (req.url.endsWith('/api/v1/totp/validate')) {
            return sessionEnvelope(jwt)
        }

        if (req.url.endsWith('/api/v1/auth/oauth2/redirect')) {
            return { success: true, payload: { redirect_url: 'https://idp.test' } }
        }

        return sessionEnvelope(jwt)
    })

    try {
        const usernamePassword = client.buildUsernamePassword('client-key')
        await usernamePassword.authenticate('ada', 'secret')
        await usernamePassword.validateEmailCode('123456')

        const oauth2 = client.buildOAuth2()
        const redirect = await oauth2.redirect('client-key')

        const urls = requests
            .filter((req) => !req.url.endsWith('/api/v1/public_keys'))
            .map((req) => req.url)

        assert.equal(redirect, 'https://idp.test')
        assert.equal(urls[0], 'https://auth.test/api/v1/auth/authenticate')
        assert.equal(urls[1], 'https://auth.test/api/v1/totp/validate')
        assert.equal(urls[2], 'https://auth.test/api/v1/auth/oauth2/redirect')
    } finally {
        restore()
    }
})

test('entity wrappers cover the full route surface', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return { success: true, payload: { ok: true } }
    })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)

        await client.findUserByUsername('ada')
        await client.findUsersByIds({ user_ids: ['u1'] })
        await client.updateUser('u1', { username: 'ada2' })
        await client.deleteUser('u1')
        await client.listUserRolesByUserId('u1')
        await client.createUserRole('u1', 'r1')
        await client.deleteUserRole('u1', 'r1')
        await client.listUserPermissionsByUserId('u1')
        await client.createUserPermissionGrant({ user_id: 'u1', permission: 'p' })
        await client.deleteUserPermissionGrant({ user_id: 'u1', permission: 'p' })
        await client.listUserAuthoritiesByUserId('u1')
        await client.createUserAuthority('u1', { client_key: 'ck', params: { a: 1 } })
        await client.findUserAuthorityByUserIdAndAuthorityId('u1', 'a1')
        await client.updateUserAuthority({ user_id: 'u1', authority_id: 'a1', params: { a: 2 } })
        await client.deleteUserAuthority('u1', 'a1')
        await client.listAllAuthorities()
        await client.findAuthorityById('a1')
        await client.findAuthorityByStrategy('username_password')
        await client.createAuthority({ name: 'a' })
        await client.updateAuthority('a1', { name: 'a2' })
        await client.deleteAuthority('a1')
        await client.listAllRoles()
        await client.findRoleById('r1')
        await client.findRoleByName('admin')
        await client.createRole({ name: 'admin' })
        await client.updateRole('r1', { name: 'admin2' })
        await client.deleteRole('r1')
        await client.listRolePermissionGrantsByRoleId('r1')
        await client.createRolePermissionGrant({ role_id: 'r1', permission: 'p' })
        await client.deleteRolePermissionGrant({ role_id: 'r1', permission: 'p' })
        await client.listRoleRoleGrantChildren('r1')
        await client.createRoleRoleGrant({ role_id: 'r1', child_role_id: 'r2' })
        await client.deleteRoleRoleGrant({ role_id: 'r1', child_role_id: 'r2' })
        await client.listAllPermissions()
        await client.findPermissionByParts('p')
        await client.deletePermission('p')
        await client.findInvitation('i1')
        await client.createInvitation({ user: { username: 'ada' } })
        await client.acceptInvitation({
            invitation_id: 'i1',
            user: { username: 'ada' },
            user_authority: { client_key: 'ck', params: {} },
        })
        await client.fetchSetting('bootstrap.plan')
        await client.saveSetting({ key: 'k', value: 1 })
        await client.listAllPublicKeys()
        await client.findPublicKeyById('pk1')
        await client.createPublicKey()
        await client.deletePublicKey('pk1')
        await client.healthcheck()
        await client.livecheck()
        await client.mintCredential('u1', 'a1', 3600)
        await client.revokeCredential('u1', 'a1')
        await client.listAllInvitations({ page: 2, per_page: 50 })

        const urls = requests.map((req) => `${req.method} ${req.url}`)

        assert.equal(urls[1], 'GET https://auth.test/api/v1/users/by_username/ada')
        assert.equal(urls[2], 'POST https://auth.test/api/v1/users/by_ids')
        assert.equal(urls[3], 'PUT https://auth.test/api/v1/users/u1')
        assert.equal(urls[4], 'DELETE https://auth.test/api/v1/users/u1')
        assert.equal(urls[5], 'GET https://auth.test/api/v1/users/u1/roles')
        assert.equal(urls[6], 'POST https://auth.test/api/v1/users/u1/roles/r1')
        assert.equal(urls[7], 'DELETE https://auth.test/api/v1/users/u1/roles/r1')
        assert.equal(urls[8], 'GET https://auth.test/api/v1/users/u1/permissions')
        assert.equal(urls[9], 'POST https://auth.test/api/v1/users/u1/permissions/p')
        assert.equal(urls[10], 'DELETE https://auth.test/api/v1/users/u1/permissions/p')
        assert.equal(urls[11], 'GET https://auth.test/api/v1/users/u1/authorities')
        assert.equal(urls[12], 'POST https://auth.test/api/v1/users/u1/authorities')
        assert.equal(urls[13], 'GET https://auth.test/api/v1/users/u1/authorities/a1')
        assert.equal(urls[14], 'PUT https://auth.test/api/v1/users/u1/authorities/a1')
        assert.equal(urls[15], 'DELETE https://auth.test/api/v1/users/u1/authorities/a1')
        assert.equal(urls[16], 'GET https://auth.test/api/v1/authorities')
        assert.equal(urls[17], 'GET https://auth.test/api/v1/authorities/a1')
        assert.equal(urls[18], 'GET https://auth.test/api/v1/authorities/by_strategy/username_password')
        assert.equal(urls[19], 'POST https://auth.test/api/v1/authorities')
        assert.equal(urls[20], 'PUT https://auth.test/api/v1/authorities/a1')
        assert.equal(urls[21], 'DELETE https://auth.test/api/v1/authorities/a1')
        assert.equal(urls[22], 'GET https://auth.test/api/v1/roles')
        assert.equal(urls[23], 'GET https://auth.test/api/v1/roles/r1')
        assert.equal(urls[24], 'GET https://auth.test/api/v1/roles/by_name/admin')
        assert.equal(urls[25], 'POST https://auth.test/api/v1/roles')
        assert.equal(urls[26], 'PUT https://auth.test/api/v1/roles/r1')
        assert.equal(urls[27], 'DELETE https://auth.test/api/v1/roles/r1')
        assert.equal(urls[28], 'GET https://auth.test/api/v1/roles/r1/permissions')
        assert.equal(urls[29], 'POST https://auth.test/api/v1/roles/r1/permissions/p')
        assert.equal(urls[30], 'DELETE https://auth.test/api/v1/roles/r1/permissions/p')
        assert.equal(urls[31], 'GET https://auth.test/api/v1/roles/r1/roles')
        assert.equal(urls[32], 'POST https://auth.test/api/v1/roles/r1/roles/r2')
        assert.equal(urls[33], 'DELETE https://auth.test/api/v1/roles/r1/roles/r2')
        assert.equal(urls[34], 'GET https://auth.test/api/v1/permissions')
        assert.equal(urls[35], 'GET https://auth.test/api/v1/permissions/p')
        assert.equal(urls[36], 'DELETE https://auth.test/api/v1/permissions/p')
        assert.equal(urls[37], 'GET https://auth.test/api/v1/invitations/i1')
        assert.equal(urls[38], 'POST https://auth.test/api/v1/invitations')
        assert.equal(urls[39], 'POST https://auth.test/api/v1/invitations/i1')
        assert.equal(urls[40], 'GET https://auth.test/api/v1/settings/bootstrap.plan')
        assert.equal(urls[41], 'POST https://auth.test/api/v1/settings')
        assert.equal(urls[42], 'GET https://auth.test/api/v1/public_keys')
        assert.equal(urls[43], 'GET https://auth.test/api/v1/public_keys/pk1')
        assert.equal(urls[44], 'POST https://auth.test/api/v1/public_keys')
        assert.equal(urls[45], 'DELETE https://auth.test/api/v1/public_keys/pk1')
        assert.equal(urls[46], 'GET https://auth.test/api/v1/__meta/healthcheck')
        assert.equal(urls[47], 'GET https://auth.test/api/v1/__meta/livecheck')
        assert.equal(urls[48], 'POST https://auth.test/api/v1/users/u1/authorities/a1/credential')
        assert.equal(urls[49], 'POST https://auth.test/api/v1/users/u1/authorities/a1/credential/revoke')
        assert.equal(urls[50], 'GET https://auth.test/api/v1/invitations?page=2&per_page=50')
    } finally {
        restore()
    }
})

test('exchangeRefreshToken exchanges without installing a session', async () => {
    const oldJwt = await signJwt({ sub: 'old' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/refresh_tokens')) {
            return {
                success: true,
                payload: { jwt: 'raw-jwt', refresh_token: 'rotated', user_id: 'u' },
            }
        }

        return keysEnvelope()
    })

    try {
        await storage.set('OXIDAUTH_JWT', oldJwt)

        const payload = await client.exchangeRefreshToken({ refresh_token: 'spent-me' })

        assert.deepEqual(payload, { jwt: 'raw-jwt', refresh_token: 'rotated', user_id: 'u' })

        const exchange = requests.find((req) => req.url.endsWith('/api/v1/refresh_tokens'))

        assert.equal(exchange.method, 'POST')
        assert.deepEqual(exchange.body, { refresh_token: 'spent-me' })
        assert.equal(exchange.headers.Authorization, `Bearer ${oldJwt}`)
        assert.equal(await client.getToken(), oldJwt)
        assert.equal(await client.getRefreshToken(), undefined)
    } finally {
        restore()
    }
})

test('registerRaw returns the payload without installing a session', async () => {
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/auth/register')) {
            return { success: true, payload: { jwt: 'raw', refresh_token: 'rt' } }
        }

        return keysEnvelope()
    })

    try {
        const payload = await client.registerRaw({
            client_key: 'client-key',
            params: { username: 'ada', password: 'secret' },
        })

        assert.deepEqual(payload, { jwt: 'raw', refresh_token: 'rt' })

        const register = requests.find((req) => req.url.endsWith('/api/v1/auth/register'))

        assert.equal(register.method, 'POST')
        assert.deepEqual(register.body, {
            client_key: 'client-key',
            params: { username: 'ada', password: 'secret' },
        })
        assert.equal(await client.getToken(), undefined)
        assert.equal(storage.map.has('OXIDAUTH_JWT'), false)
    } finally {
        restore()
    }
})

test('recovery raw methods return the full envelope', async () => {
    const { client, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/auth/oauth2/redirect')) {
            return { success: true, payload: { redirect_url: 'https://idp.test' } }
        }

        return { success: true, payload: { ok: true } }
    })

    try {
        const forgot = await client.forgotPasswordRaw({ client_key: 'ck', username: 'u1' })
        const update = await client.updatePasswordRaw({ code: 'C', username: 'ada' })
        const redirect = await client.oauth2RedirectRaw('client-key', 'ada@example.com')

        assert.deepEqual(forgot, { success: true, payload: { ok: true } })
        assert.deepEqual(requests[0].body, { client_key: 'ck', username: 'u1' })
        assert.deepEqual(requests[1].body, { code: 'C', username: 'ada' })
        assert.deepEqual(redirect, {
            success: true,
            payload: { redirect_url: 'https://idp.test' },
        })
        assert.deepEqual(requests[2].body, {
            client_key: 'client-key',
            email: 'ada@example.com',
        })
    } finally {
        restore()
    }
})

test('single-value wrappers accept Rust-shaped objects', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const { client, storage, requests, restore } = setup((req) => {
        if (req.url.endsWith('/api/v1/public_keys')) {
            return keysEnvelope()
        }

        return { success: true, payload: { ok: true } }
    })

    try {
        await storage.set('OXIDAUTH_JWT', jwt)

        await client.can({ permission: 'oxidauth:users:read' })
        await client.findUserById({ user_id: 'u1' })
        await client.updateUser({ user_id: 'u1' }, { username: 'ada2' })
        await client.fetchSetting({ key: 'bootstrap.plan' })

        const urls = requests.slice(1).map((req) => `${req.method} ${req.url}`)

        assert.equal(urls[0], 'GET https://auth.test/api/v1/can/oxidauth%3Ausers%3Aread')
        assert.equal(urls[1], 'GET https://auth.test/api/v1/users/u1')
        assert.equal(urls[2], 'PUT https://auth.test/api/v1/users/u1')
        assert.deepEqual(requests[3].body, { user: { username: 'ada2' } })
        assert.equal(urls[3], 'GET https://auth.test/api/v1/settings/bootstrap.plan')
    } finally {
        restore()
    }
})

test('StateKey exposes the session storage keys', () => {
    assert.equal(StateKey.Jwt, 'OXIDAUTH_JWT')
    assert.equal(StateKey.RefreshToken, 'OXIDAUTH_REFRESH_TOKEN')
    assert.equal(StateKey.PublicKeys, 'OXIDAUTH_PUBLIC_KEYS')
})
