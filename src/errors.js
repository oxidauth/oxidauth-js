function formatErrors(errors) {
    if (errors === undefined || errors === null) {
        return undefined
    }

    if (Array.isArray(errors)) {
        const parts = errors.map((error) => {
            if (typeof error === 'string') {
                return error
            }

            if (error && typeof error === 'object') {
                return error.display || error.name || error.message || JSON.stringify(error)
            }

            return String(error)
        })

        return parts.length > 0 ? parts.join(', ') : undefined
    }

    if (typeof errors === 'string') {
        return errors
    }

    if (errors instanceof Error) {
        return errors.message
    }

    return JSON.stringify(errors)
}

// Mirrors the Rust client's `Resource` enum display strings
// (oxidauth-rs/src/client/mod.rs).
export const Resource = Object.freeze({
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

// Mirrors the Rust client's `ClientErrorKind` (oxidauth-rs/src/client/mod.rs).
// `AuthError` and `RefreshError` exist in the Rust enum and Display but are
// never raised by its production code (auth/refresh failures arrive as
// `Other` with a reason); they are exported for taxonomy completeness.
export const ClientErrorKind = Object.freeze({
    NoJwtFound: 'NoJwtFound',
    AuthError: 'AuthError',
    RefreshError: 'RefreshError',
    EmptyPayload: 'EmptyPayload',
    APIResponseError: 'APIResponseError',
    UrlParseError: 'UrlParseError',
    Other: 'Other',
})

// Default mapping from a JS error `type` to the Rust kind raised at the
// equivalent site in oxidauth-rs; `reason` mirrors the Rust
// `ClientErrorKind::Other(reason)` string. Throw sites where one JS type
// covers several Rust raise sites override via options `{ kind, reason }`.
const TYPE_KINDS = {
    NO_HOST: { kind: ClientErrorKind.UrlParseError },
    INVALID_HOST: { kind: ClientErrorKind.UrlParseError },
    NO_TOKEN_FOUND_ERR: { kind: ClientErrorKind.NoJwtFound },
    TOKEN_NOT_VALID: { kind: ClientErrorKind.Other, reason: 'failed to validate jwt' },
    TOKEN_EXPIRED: { kind: ClientErrorKind.Other, reason: 'failed to validate jwt' },
    IMPORT_SPKI_ERR: { kind: ClientErrorKind.Other, reason: 'failed to validate jwt' },
    FETCH_PUBLIC_KEYS_ERR: { kind: ClientErrorKind.Other, reason: 'unable to fetch public keys' },
    EMPTY_PUBLIC_KEYS: { kind: ClientErrorKind.Other, reason: 'no public keys found' },
    NO_REFRESH_TOKEN_FOR_EXCHANGE: {
        kind: ClientErrorKind.Other,
        reason: "can't refresh -- no refresh token found",
    },
    EXCHANGE_REFRESH_TOKEN_ERR: { kind: ClientErrorKind.Other, reason: '' },
    AUTHENTICATE_ERR: { kind: ClientErrorKind.Other, reason: 'failed authenticate response' },
    REGISTER_ERR: { kind: ClientErrorKind.APIResponseError },
    FORGOT_PASSWORD_ERR: { kind: ClientErrorKind.APIResponseError },
    UPDATE_PASSWORD_ERR: { kind: ClientErrorKind.APIResponseError },
    CHECK_PERMISSION_ERR: { kind: ClientErrorKind.APIResponseError },
    REQUEST_ERR: { kind: ClientErrorKind.APIResponseError },
    NO_PERMISSION_TO_CHECK: {
        kind: ClientErrorKind.Other,
        reason: 'no permission provided to check against',
    },
    FETCH_ERR: { kind: ClientErrorKind.Other, reason: 'http request failed' },
    RESPONSE_PARSE_ERR: { kind: ClientErrorKind.Other, reason: 'failed to deserialize response' },
    STORAGE_GET_ERR: { kind: ClientErrorKind.Other, reason: 'unable to access storage' },
    STORAGE_SET_ERR: { kind: ClientErrorKind.Other, reason: 'unable to access storage' },
    STORAGE_REMOVE_ERR: { kind: ClientErrorKind.Other, reason: 'unable to access storage' },
    STORAGE_RESET_ERR: { kind: ClientErrorKind.Other, reason: 'unable to access storage' },
    EMPTY_PAYLOAD: { kind: ClientErrorKind.EmptyPayload },
}

function emptyPayloadMessage(options) {
    const { resource, method } = options

    if (resource === undefined && method === undefined) {
        return undefined
    }

    return `received an empty payload when a response payload was expected for resource ${resource ?? 'unknown'} method ${method ?? 'unknown'}`
}

export class OxidAuthError extends Error {
    constructor(type, err, options = {}) {
        const errors = options.errors ?? (Array.isArray(err) ? err : undefined)
        const formatted = formatErrors(errors === undefined ? err : errors)
        const message =
            formatted ??
            (type === 'EMPTY_PAYLOAD' ? emptyPayloadMessage(options) : undefined) ??
            (err instanceof Error ? err.message : String(err ?? type))

        super(message, options.cause ? { cause: options.cause } : undefined)

        const mapped = TYPE_KINDS[type]

        this.name = type
        this.type = type
        this.errors = errors
        this.kind = options.kind ?? mapped?.kind
        this.reason = 'reason' in options ? options.reason : mapped?.reason
        this.resource = options.resource
        this.method = options.method
        this.cause = options.cause ?? (err instanceof Error ? err : undefined)
    }
}
