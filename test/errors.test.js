import test from 'node:test'
import assert from 'node:assert/strict'

import { ClientErrorKind, OxidAuthError, Resource } from '../index.js'

test('Resource mirrors the Rust client display strings', () => {
    assert.deepEqual(Resource, {
        AUTH: 'auth',
        AUTHORITY: 'authority',
        PERMISSION: 'permission',
        PUBLIC_KEY: 'public_key',
        REFRESH_TOKEN: 'refresh_token',
        ROLE: 'role',
        ROLE_PERMISSION_GRANT: 'role_permission_grant',
        ROLE_ROLE_GRANT: 'role_role_grant',
        SETTING: 'setting',
        TOTP: 'totp',
        USER: 'user',
        USER_AUTHORITY: 'user_authority',
        USER_PERMISSION_GRANT: 'user_permission_grant',
        USER_ROLE: 'user_role',
    })
})

test('Resource is frozen', () => {
    assert.throws(() => {
        Resource.USER = 'changed'
    }, TypeError)
})

test('OxidAuthError carries resource and method', () => {
    const err = new OxidAuthError('REQUEST_ERR', 'boom', {
        resource: Resource.USER,
        method: 'find_user_by_id',
    })

    assert.equal(err.type, 'REQUEST_ERR')
    assert.equal(err.message, 'boom')
    assert.equal(err.resource, 'user')
    assert.equal(err.method, 'find_user_by_id')
})

test('error arrays join with the Rust separator', () => {
    const err = new OxidAuthError('REQUEST_ERR', [
        { name: 'BoxedError', display: 'first' },
        { name: 'BoxedError', display: 'second' },
    ])

    assert.equal(err.message, 'first, second')
})

test('EMPTY_PAYLOAD names the resource and method', () => {
    const err = new OxidAuthError('EMPTY_PAYLOAD', undefined, {
        resource: Resource.USER_AUTHORITY,
        method: 'create_user_authority',
    })

    assert.equal(err.type, 'EMPTY_PAYLOAD')
    assert.match(
        err.message,
        /empty payload.*resource user_authority method create_user_authority/,
    )
})

test('EMPTY_PAYLOAD without meta still constructs', () => {
    const err = new OxidAuthError('EMPTY_PAYLOAD')

    assert.equal(err.type, 'EMPTY_PAYLOAD')
    assert.equal(err.message, 'EMPTY_PAYLOAD')
})

test('ClientErrorKind mirrors the Rust enum variants', () => {
    assert.deepEqual(ClientErrorKind, {
        NoJwtFound: 'NoJwtFound',
        AuthError: 'AuthError',
        RefreshError: 'RefreshError',
        EmptyPayload: 'EmptyPayload',
        APIResponseError: 'APIResponseError',
        UrlParseError: 'UrlParseError',
        Other: 'Other',
    })
})

test('every JS error type carries its Rust kind and reason', () => {
    const cases = [
        ['NO_HOST', ClientErrorKind.UrlParseError, undefined],
        ['INVALID_HOST', ClientErrorKind.UrlParseError, undefined],
        ['NO_TOKEN_FOUND_ERR', ClientErrorKind.NoJwtFound, undefined],
        ['TOKEN_NOT_VALID', ClientErrorKind.Other, 'failed to validate jwt'],
        ['TOKEN_EXPIRED', ClientErrorKind.Other, 'failed to validate jwt'],
        ['IMPORT_SPKI_ERR', ClientErrorKind.Other, 'failed to validate jwt'],
        ['FETCH_PUBLIC_KEYS_ERR', ClientErrorKind.Other, 'unable to fetch public keys'],
        ['EMPTY_PUBLIC_KEYS', ClientErrorKind.Other, 'no public keys found'],
        [
            'NO_REFRESH_TOKEN_FOR_EXCHANGE',
            ClientErrorKind.Other,
            "can't refresh -- no refresh token found",
        ],
        ['EXCHANGE_REFRESH_TOKEN_ERR', ClientErrorKind.Other, ''],
        ['AUTHENTICATE_ERR', ClientErrorKind.Other, 'failed authenticate response'],
        ['REGISTER_ERR', ClientErrorKind.APIResponseError, undefined],
        ['FORGOT_PASSWORD_ERR', ClientErrorKind.APIResponseError, undefined],
        ['UPDATE_PASSWORD_ERR', ClientErrorKind.APIResponseError, undefined],
        ['CHECK_PERMISSION_ERR', ClientErrorKind.APIResponseError, undefined],
        ['REQUEST_ERR', ClientErrorKind.APIResponseError, undefined],
        [
            'NO_PERMISSION_TO_CHECK',
            ClientErrorKind.Other,
            'no permission provided to check against',
        ],
        ['FETCH_ERR', ClientErrorKind.Other, 'http request failed'],
        ['RESPONSE_PARSE_ERR', ClientErrorKind.Other, 'failed to deserialize response'],
        ['STORAGE_GET_ERR', ClientErrorKind.Other, 'unable to access storage'],
        ['STORAGE_SET_ERR', ClientErrorKind.Other, 'unable to access storage'],
        ['STORAGE_REMOVE_ERR', ClientErrorKind.Other, 'unable to access storage'],
        ['STORAGE_RESET_ERR', ClientErrorKind.Other, 'unable to access storage'],
        ['EMPTY_PAYLOAD', ClientErrorKind.EmptyPayload, undefined],
    ]

    for (const [type, kind, reason] of cases) {
        const err = new OxidAuthError(type)

        assert.equal(err.kind, kind, type)
        assert.equal(err.reason, reason, type)
    }
})

test('options override the mapped kind and reason', () => {
    const err = new OxidAuthError('AUTHENTICATE_ERR', 'boom', {
        kind: ClientErrorKind.APIResponseError,
        reason: undefined,
    })

    assert.equal(err.kind, ClientErrorKind.APIResponseError)
    assert.equal(err.reason, undefined)
})

test('unknown types carry no kind', () => {
    const err = new OxidAuthError('SOMETHING_NEW')

    assert.equal(err.kind, undefined)
    assert.equal(err.reason, undefined)
})
