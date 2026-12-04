const MAX_TOKEN_BYTES = 16 * 1024
const MAX_HEADER_BYTES = 1024
const MAX_PAYLOAD_BYTES = 12 * 1024
const MAX_SIGNATURE_BYTES = 1024
const MAX_JWKS_BYTES = 64 * 1024
const MAX_JWKS_KEYS = 32
const MAX_JSON_DEPTH = 32

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })
const base64UrlPattern = /^[A-Za-z0-9_-]+$/
const keyIdPattern = /^[A-Za-z0-9._:-]{1,128}$/
const verificationKeyCache = new WeakMap<object, Promise<CryptoKey>>()

type SupportedAlgorithm = 'HS256' | 'ES256' | 'RS256'

interface EcVerificationKey {
  readonly kty: 'EC'
  readonly alg: 'ES256'
  readonly kid: string
  readonly crv: 'P-256'
  readonly x: string
  readonly y: string
}

interface RsaVerificationKey {
  readonly kty: 'RSA'
  readonly alg: 'RS256'
  readonly kid: string
  readonly n: string
  readonly e: string
}

interface OctKey {
  readonly kty: 'oct'
  readonly alg: 'HS256'
  readonly kid?: string
  readonly k: string
}

type SupportedJwk = EcVerificationKey | RsaVerificationKey | OctKey

export interface JsonWebKeySet {
  readonly keys: readonly SupportedJwk[]
}

export interface JwtVerificationOptions {
  readonly jwtSecret?: string
  readonly jwks?: JsonWebKeySet | null
  readonly nowSeconds?: number
}

interface ParsedJwt {
  readonly alg: SupportedAlgorithm
  readonly kid?: string
  readonly signingInput: Uint8Array
  readonly signature: Uint8Array
  readonly payload: Readonly<Record<string, unknown>>
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function hasOnlyKeys(value: Record<string, unknown>, allowed: readonly string[]): boolean {
  const allowedKeys = new Set(allowed)
  return Object.keys(value).every((key) => allowedKeys.has(key))
}

function skipWhitespace(source: string, offset: number): number {
  while (offset < source.length && /\s/.test(source[offset]!)) offset += 1
  return offset
}

function scanJsonString(source: string, offset: number): number | null {
  if (source[offset] !== '"') return null
  for (let index = offset + 1; index < source.length; index += 1) {
    if (source[index] === '\\') {
      index += 1
      continue
    }
    if (source[index] === '"') return index + 1
  }
  return null
}

function scanJsonValue(source: string, offset: number, depth: number): number | null {
  if (depth > MAX_JSON_DEPTH) return null
  offset = skipWhitespace(source, offset)
  const first = source[offset]
  if (first === '"') return scanJsonString(source, offset)
  if (first === '{') return scanJsonObject(source, offset, depth + 1)
  if (first === '[') return scanJsonArray(source, offset, depth + 1)
  let end = offset
  while (end < source.length && !/[\s,}\]]/.test(source[end]!)) end += 1
  return end === offset ? null : end
}

function scanJsonObject(source: string, offset: number, depth: number): number | null {
  if (depth > MAX_JSON_DEPTH) return null
  const keys = new Set<string>()
  offset = skipWhitespace(source, offset + 1)
  if (source[offset] === '}') return offset + 1
  while (offset < source.length) {
    const keyEnd = scanJsonString(source, offset)
    if (keyEnd === null) return null
    let key: unknown
    try {
      key = JSON.parse(source.slice(offset, keyEnd))
    } catch {
      return null
    }
    if (typeof key !== 'string' || keys.has(key)) return null
    keys.add(key)
    offset = skipWhitespace(source, keyEnd)
    if (source[offset] !== ':') return null
    const valueEnd = scanJsonValue(source, offset + 1, depth)
    if (valueEnd === null) return null
    offset = skipWhitespace(source, valueEnd)
    if (source[offset] === '}') return offset + 1
    if (source[offset] !== ',') return null
    offset = skipWhitespace(source, offset + 1)
  }
  return null
}

function scanJsonArray(source: string, offset: number, depth: number): number | null {
  if (depth > MAX_JSON_DEPTH) return null
  offset = skipWhitespace(source, offset + 1)
  if (source[offset] === ']') return offset + 1
  while (offset < source.length) {
    const valueEnd = scanJsonValue(source, offset, depth)
    if (valueEnd === null) return null
    offset = skipWhitespace(source, valueEnd)
    if (source[offset] === ']') return offset + 1
    if (source[offset] !== ',') return null
    offset = skipWhitespace(source, offset + 1)
  }
  return null
}

function parseStrictObject(source: string, maximumBytes: number): Record<string, unknown> | null {
  if (encoder.encode(source).byteLength > maximumBytes) return null
  let value: unknown
  try {
    value = JSON.parse(source)
  } catch {
    return null
  }
  const start = skipWhitespace(source, 0)
  const end = scanJsonValue(source, start, 0)
  if (end === null || skipWhitespace(source, end) !== source.length || !isRecord(value)) return null
  return value
}

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

function decodeBase64Url(value: string, maximumBytes: number): Uint8Array | null {
  if (
    value.length === 0 || value.length > maximumBytes * 2 ||
    !base64UrlPattern.test(value) || value.length % 4 === 1
  ) return null
  const padded = value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4)
  let binary: string
  try {
    binary = atob(padded)
  } catch {
    return null
  }
  if (binary.length > maximumBytes) return null
  const result = Uint8Array.from(binary, (character) => character.charCodeAt(0))
  return encodeBase64Url(result) === value ? result : null
}

function decodeJsonSegment(segment: string, maximumBytes: number): Record<string, unknown> | null {
  const bytes = decodeBase64Url(segment, maximumBytes)
  if (bytes === null) return null
  try {
    return parseStrictObject(decoder.decode(bytes), maximumBytes)
  } catch {
    return null
  }
}

function validKeyUsage(value: Record<string, unknown>, required: boolean): boolean {
  const usage = value.use === 'sig'
  const extractable = value.ext === true
  const operations = Array.isArray(value.key_ops) &&
    value.key_ops.length === 1 && value.key_ops[0] === 'verify'
  return required
    ? usage && extractable && operations
    : (value.use === undefined || usage) &&
      (value.ext === undefined || extractable) &&
      (value.key_ops === undefined || operations)
}

function normalizeJwk(value: unknown): SupportedJwk | null {
  if (!isRecord(value) || typeof value.kty !== 'string') return null
  if (value.kty === 'EC') {
    if (!validKeyUsage(value, true) ||
      !hasOnlyKeys(value, ['kty', 'kid', 'use', 'key_ops', 'alg', 'ext', 'crv', 'x', 'y']) ||
      value.alg !== 'ES256' || value.crv !== 'P-256' ||
      typeof value.kid !== 'string' || !keyIdPattern.test(value.kid) ||
      typeof value.x !== 'string' || decodeBase64Url(value.x, 32)?.byteLength !== 32 ||
      typeof value.y !== 'string' || decodeBase64Url(value.y, 32)?.byteLength !== 32) return null
    return Object.freeze({
      kty: 'EC', alg: 'ES256', kid: value.kid, crv: 'P-256', x: value.x, y: value.y,
    })
  }
  if (value.kty === 'RSA') {
    if (!validKeyUsage(value, true) ||
      !hasOnlyKeys(value, ['kty', 'kid', 'use', 'key_ops', 'alg', 'ext', 'n', 'e']) ||
      value.alg !== 'RS256' || typeof value.kid !== 'string' || !keyIdPattern.test(value.kid) ||
      typeof value.n !== 'string' || typeof value.e !== 'string') return null
    const modulus = decodeBase64Url(value.n, 1024)
    const exponent = decodeBase64Url(value.e, 4)
    if (modulus === null || modulus.byteLength < 256 || modulus[0] === 0 ||
      exponent === null || exponent.byteLength < 1 || exponent.byteLength > 4 || exponent[0] === 0) return null
    let exponentValue = 0
    for (const byte of exponent) exponentValue = exponentValue * 256 + byte
    if (exponentValue < 3 || exponentValue % 2 === 0) return null
    return Object.freeze({ kty: 'RSA', alg: 'RS256', kid: value.kid, n: value.n, e: value.e })
  }
  if (value.kty === 'oct') {
    if (!validKeyUsage(value, false) ||
      !hasOnlyKeys(value, ['kty', 'kid', 'use', 'key_ops', 'alg', 'ext', 'k']) ||
      value.alg !== 'HS256' || (value.kid !== undefined && (
        typeof value.kid !== 'string' || !keyIdPattern.test(value.kid)
      )) || typeof value.k !== 'string') return null
    const key = decodeBase64Url(value.k, 1024)
    if (key === null || key.byteLength < 32) return null
    return Object.freeze({
      kty: 'oct', alg: 'HS256', k: value.k,
      ...(typeof value.kid === 'string' ? { kid: value.kid } : {}),
    })
  }
  return null
}

export function parseJwks(raw: string | undefined): JsonWebKeySet | null {
  if (raw === undefined || raw.length === 0 || encoder.encode(raw).byteLength > MAX_JWKS_BYTES) return null
  const parsed = parseStrictObject(raw, MAX_JWKS_BYTES)
  if (parsed === null || !hasOnlyKeys(parsed, ['keys']) || !Array.isArray(parsed.keys) ||
    parsed.keys.length < 1 || parsed.keys.length > MAX_JWKS_KEYS) return null
  const keys: SupportedJwk[] = []
  const asymmetricKids = new Set<string>()
  let octKeys = 0
  for (const rawKey of parsed.keys) {
    const key = normalizeJwk(rawKey)
    if (key === null) return null
    if (key.kty === 'oct') {
      octKeys += 1
      if (octKeys > 1) return null
    } else {
      if (asymmetricKids.has(key.kid)) return null
      asymmetricKids.add(key.kid)
    }
    keys.push(key)
  }
  return Object.freeze({ keys: Object.freeze(keys) })
}

export function isJwtConfigurationValid(
  jwtSecret: string | undefined,
  jwks: JsonWebKeySet | null,
): boolean {
  if (jwtSecret === undefined || jwks === null) return false
  const secret = encoder.encode(jwtSecret)
  if (secret.byteLength < 32 || secret.byteLength > 1024) return false
  const octKeys = jwks.keys.filter((key): key is OctKey => key.kty === 'oct')
  if (octKeys.length !== 1 || !jwks.keys.some((key) => key.kty === 'EC' || key.kty === 'RSA')) return false
  const mirroredSecret = decodeBase64Url(octKeys[0]!.k, 1024)
  if (mirroredSecret === null || mirroredSecret.byteLength !== secret.byteLength) return false
  let difference = 0
  for (let index = 0; index < secret.byteLength; index += 1) {
    difference |= secret[index]! ^ mirroredSecret[index]!
  }
  return difference === 0
}

function parseJwt(jwt: string): ParsedJwt | null {
  if (typeof jwt !== 'string' || jwt.length === 0 || encoder.encode(jwt).byteLength > MAX_TOKEN_BYTES) return null
  const segments = jwt.split('.')
  if (segments.length !== 3) return null
  const [encodedHeader, encodedPayload, encodedSignature] = segments
  if (encodedHeader === undefined || encodedPayload === undefined || encodedSignature === undefined) return null
  const header = decodeJsonSegment(encodedHeader, MAX_HEADER_BYTES)
  const payload = decodeJsonSegment(encodedPayload, MAX_PAYLOAD_BYTES)
  const signature = decodeBase64Url(encodedSignature, MAX_SIGNATURE_BYTES)
  if (header === null || payload === null || signature === null ||
    !hasOnlyKeys(header, ['alg', 'kid', 'typ']) ||
    !(['HS256', 'ES256', 'RS256'] as const).includes(header.alg as SupportedAlgorithm) ||
    (header.typ !== undefined && header.typ !== 'JWT') ||
    (header.kid !== undefined && (typeof header.kid !== 'string' || !keyIdPattern.test(header.kid)))) return null
  const alg = header.alg as SupportedAlgorithm
  if ((alg === 'ES256' || alg === 'RS256') && typeof header.kid !== 'string') return null
  if (alg === 'HS256' && header.kid !== undefined) return null
  if ((alg === 'HS256' && signature.byteLength !== 32) ||
    (alg === 'ES256' && signature.byteLength !== 64)) return null
  return {
    alg,
    ...(typeof header.kid === 'string' ? { kid: header.kid } : {}),
    signingInput: encoder.encode(`${encodedHeader}.${encodedPayload}`),
    signature,
    payload,
  }
}

function validNumericDate(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function validTemporalClaims(payload: Readonly<Record<string, unknown>>, nowSeconds: number): boolean {
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) return false
  if (!validNumericDate(payload.exp) || payload.exp <= nowSeconds) return false
  if (payload.nbf !== undefined && (!validNumericDate(payload.nbf) || payload.nbf > nowSeconds)) return false
  return true
}

async function verifyHmac(parsed: ParsedJwt, secret: string | undefined): Promise<boolean> {
  if (secret === undefined) return false
  const secretBytes = encoder.encode(secret)
  if (secretBytes.byteLength < 32 || secretBytes.byteLength > 1024) return false
  const key = await crypto.subtle.importKey(
    'raw', secretBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify'],
  )
  return await crypto.subtle.verify('HMAC', key, parsed.signature, parsed.signingInput)
}

async function verifyAsymmetric(parsed: ParsedJwt, jwks: JsonWebKeySet | null | undefined): Promise<boolean> {
  if (jwks === null || jwks === undefined || parsed.kid === undefined) return false
  const matches = jwks.keys.filter((key) =>
    key.kty !== 'oct' && key.alg === parsed.alg && key.kid === parsed.kid
  )
  if (matches.length !== 1) return false
  const key = matches[0]!
  if (key.kty === 'EC' && parsed.alg === 'ES256') {
    let imported = verificationKeyCache.get(key)
    if (imported === undefined) {
      imported = crypto.subtle.importKey('jwk', {
        kty: 'EC', alg: 'ES256', ext: true, key_ops: ['verify'],
        crv: 'P-256', x: key.x, y: key.y,
      }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
      verificationKeyCache.set(key, imported)
    }
    const cryptoKey = await imported
    return await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' }, cryptoKey, parsed.signature, parsed.signingInput,
    )
  }
  if (key.kty === 'RSA' && parsed.alg === 'RS256') {
    const modulus = decodeBase64Url(key.n, 1024)
    if (modulus === null || parsed.signature.byteLength !== modulus.byteLength) return false
    let imported = verificationKeyCache.get(key)
    if (imported === undefined) {
      imported = crypto.subtle.importKey('jwk', {
        kty: 'RSA', alg: 'RS256', ext: true, key_ops: ['verify'], n: key.n, e: key.e,
      }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify'])
      verificationKeyCache.set(key, imported)
    }
    const cryptoKey = await imported
    return await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, parsed.signature, parsed.signingInput)
  }
  return false
}

export async function verifyJwt(jwt: string, options: JwtVerificationOptions): Promise<boolean> {
  try {
    const parsed = parseJwt(jwt)
    if (parsed === null) return false
    const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000)
    if (!validTemporalClaims(parsed.payload, nowSeconds)) return false
    return parsed.alg === 'HS256'
      ? await verifyHmac(parsed, options.jwtSecret)
      : await verifyAsymmetric(parsed, options.jwks)
  } catch {
    return false
  }
}

export function extractBearerToken(authorization: string | null): string | null {
  if (authorization === null || authorization.length > MAX_TOKEN_BYTES + 7 ||
    !authorization.startsWith('Bearer ')) return null
  const token = authorization.slice(7)
  if (token.length === 0 || /\s/.test(token)) return null
  return token
}
