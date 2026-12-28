import * as jose from 'jose'

import { OxidAuthError } from './errors.js'

const CREDENTIAL_TYP = 'oxidauth+credential'
const CREDENTIAL_AUDIENCE = 'oxidauth:credential'

function decodeBase64(value) {
    if (typeof atob === 'function') {
        return atob(value)
    }

    if (typeof Buffer !== 'undefined') {
        return Buffer.from(value, 'base64').toString('utf8')
    }

    throw new Error('no base64 decoder available')
}

export function decodePayloadUnverified(token) {
    try {
        return jose.decodeJwt(token)
    } catch (err) {
        throw new OxidAuthError('TOKEN_NOT_VALID', err)
    }
}

export function decodeProtectedHeader(token) {
    try {
        return jose.decodeProtectedHeader(token)
    } catch (err) {
        throw new OxidAuthError('TOKEN_NOT_VALID', err)
    }
}

export function isCredentialToken(token, payload) {
    const header = decodeProtectedHeader(token)

    return header.typ === CREDENTIAL_TYP || payload.aud === CREDENTIAL_AUDIENCE
}

export function needsRefresh(payload, bufferSecs) {
    if (typeof payload.exp !== 'number') {
        return true
    }

    return payload.exp * 1000 - Date.now() <= bufferSecs * 1000
}

export async function importPublicKey(pem, options = {}) {
    const flexible = options.flexible ?? false

    try {
        return await jose.importSPKI(pem, 'RS256')
    } catch (err) {
        if (!flexible) {
            throw new OxidAuthError('IMPORT_SPKI_ERR', err)
        }

        try {
            const decoded = decodeBase64(pem)
            return await jose.importSPKI(decoded, 'RS256')
        } catch (err2) {
            throw new OxidAuthError('IMPORT_SPKI_ERR', err2)
        }
    }
}

export async function verifyJwtWithKeys(token, keys, options = {}) {
    const payload = decodePayloadUnverified(token)

    if (isCredentialToken(token, payload)) {
        throw new OxidAuthError('TOKEN_NOT_VALID', 'credential tokens are not session tokens')
    }

    let lastError

    for (const entry of keys) {
        const pem = typeof entry === 'string' ? entry : entry?.public_key

        if (!pem) {
            continue
        }

        try {
            const key = await importPublicKey(pem, options)
            const { payload: verified } = await jose.jwtVerify(token, key, {
                algorithms: ['RS256'],
            })

            return verified
        } catch (err) {
            if (err?.code === 'ERR_JWT_EXPIRED') {
                throw new OxidAuthError('TOKEN_EXPIRED', err)
            }

            lastError = err
        }
    }

    throw new OxidAuthError('TOKEN_NOT_VALID', lastError ?? 'no valid public key found')
}
