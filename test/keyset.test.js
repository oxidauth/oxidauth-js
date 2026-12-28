import test from 'node:test'
import assert from 'node:assert/strict'
import * as jose from 'jose'

import {
    importPublicKey,
    needsRefresh,
    verifyJwtWithKeys,
} from '../src/keyset.js'
import { OxidAuthError } from '../src/errors.js'

const { publicKey, privateKey } = await jose.generateKeyPair('RS256', {
    extractable: true,
})
const publicPem = await jose.exportSPKI(publicKey)

const { publicKey: foreignPublicKey, privateKey: foreignPrivateKey } =
    await jose.generateKeyPair('RS256', { extractable: true })
void foreignPublicKey

const base64Pem = Buffer.from(publicPem).toString('base64')

async function signJwt(payload = {}, options = {}) {
    const expiresIn = options.expiresIn ?? 300
    const exp = Math.floor(Date.now() / 1000) + expiresIn
    const jwt = new jose.SignJWT(payload)
        .setProtectedHeader({ alg: 'RS256', ...(options.header ?? {}) })
        .setExpirationTime(exp)

    return await jwt.sign(options.privateKey ?? privateKey)
}

test('importPublicKey accepts raw PEM by default', async () => {
    const key = await importPublicKey(publicPem)

    assert.ok(key)
})

test('importPublicKey rejects base64 PEM in strict mode', async () => {
    await assert.rejects(
        () => importPublicKey(base64Pem),
        (err) => err instanceof OxidAuthError && err.type === 'IMPORT_SPKI_ERR',
    )
})

test('importPublicKey accepts base64 PEM when flexible', async () => {
    const key = await importPublicKey(base64Pem, { flexible: true })

    assert.ok(key)
})

test('verifyJwtWithKeys verifies a raw PEM keyset strictly', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const payload = await verifyJwtWithKeys(jwt, [{ public_key: publicPem }], {
        flexible: false,
    })

    assert.equal(payload.sub, 'user-1')
})

test('verifyJwtWithKeys rejects a base64 PEM keyset in strict mode', async () => {
    const jwt = await signJwt({ sub: 'user-1' })

    await assert.rejects(
        () => verifyJwtWithKeys(jwt, [{ public_key: base64Pem }], { flexible: false }),
        (err) => err instanceof OxidAuthError && err.type === 'TOKEN_NOT_VALID',
    )
})

test('verifyJwtWithKeys falls back to base64 PEM when flexible', async () => {
    const jwt = await signJwt({ sub: 'user-1' })
    const payload = await verifyJwtWithKeys(jwt, [base64Pem], { flexible: true })

    assert.equal(payload.sub, 'user-1')
})

test('verifyJwtWithKeys rejects a foreign key', async () => {
    const jwt = await signJwt({ sub: 'user-1' }, { privateKey: foreignPrivateKey })

    await assert.rejects(
        () => verifyJwtWithKeys(jwt, [publicPem], { flexible: true }),
        (err) => err instanceof OxidAuthError && err.type === 'TOKEN_NOT_VALID',
    )
})

test('verifyJwtWithKeys reports expired tokens as TOKEN_EXPIRED', async () => {
    const jwt = await signJwt({ sub: 'user-1' }, { expiresIn: -10 })

    await assert.rejects(
        () => verifyJwtWithKeys(jwt, [publicPem]),
        (err) => err instanceof OxidAuthError && err.type === 'TOKEN_EXPIRED',
    )
})

test('verifyJwtWithKeys rejects credential tokens', async () => {
    const jwt = await signJwt(
        { sub: 'user-1', aud: 'oxidauth:credential' },
        { header: { typ: 'oxidauth+credential' } },
    )

    await assert.rejects(
        () => verifyJwtWithKeys(jwt, [publicPem], { flexible: true }),
        (err) => err instanceof OxidAuthError && err.type === 'TOKEN_NOT_VALID',
    )
})

test('needsRefresh flags tokens inside the buffer', () => {
    const now = Math.floor(Date.now() / 1000)

    assert.equal(needsRefresh({ exp: now + 5 }, 15), true)
    assert.equal(needsRefresh({ exp: now + 60 }, 15), false)
    assert.equal(needsRefresh({}, 15), true)
})
