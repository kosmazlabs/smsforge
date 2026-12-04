import {
  extractBearerToken,
  isJwtConfigurationValid,
  parseJwks,
  verifyJwt,
} from '../jwt.ts'
import { serviceNameFromPath } from '../routing.ts'

const NOW = 1_900_000_000
const encoder = new TextEncoder()
const secret = 'offline-hs256-test-secret-00000000000000000000000000000000'

function encodeBase64Url(value: Uint8Array | string): string {
  const bytes = typeof value === 'string' ? encoder.encode(value) : value
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(message)
}

async function hmacKey(value: string): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    'raw', encoder.encode(value), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  )
}

async function signCompact(
  headerSource: string,
  payloadSource: string,
  key: CryptoKey,
  algorithm: AlgorithmIdentifier | EcdsaParams,
): Promise<string> {
  const encodedHeader = encodeBase64Url(headerSource)
  const encodedPayload = encodeBase64Url(payloadSource)
  const signingInput = `${encodedHeader}.${encodedPayload}`
  const signature = new Uint8Array(await crypto.subtle.sign(
    algorithm, key, encoder.encode(signingInput),
  ))
  return `${signingInput}.${encodeBase64Url(signature)}`
}

async function runTests(): Promise<number> {
  let passed = 0
  const check = async (name: string, condition: boolean | Promise<boolean>) => {
    assert(await condition, name)
    passed += 1
  }

  const hsKey = await hmacKey(secret)
  const validPayload = JSON.stringify({ role: 'anon', nbf: NOW, exp: NOW + 60 })
  const validHs = await signCompact(
    JSON.stringify({ alg: 'HS256', typ: 'JWT' }), validPayload, hsKey, 'HMAC',
  )
  await check('valid HS256', verifyJwt(validHs, { jwtSecret: secret, nowSeconds: NOW }))
  await check('HS256 secret source is exact', !(await verifyJwt(validHs, {
    jwtSecret: `${secret}x`, nowSeconds: NOW,
  })))
  await check('HS256 rejects a short secret', !(await verifyJwt(validHs, {
    jwtSecret: 'too-short', nowSeconds: NOW,
  })))

  const ecPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'],
  ) as CryptoKeyPair
  const ecPublic = await crypto.subtle.exportKey('jwk', ecPair.publicKey)
  const ecJwk = {
    ...ecPublic, kid: 'test-ec-key', use: 'sig', key_ops: ['verify'], alg: 'ES256', ext: true,
  }
  const ecJwks = parseJwks(JSON.stringify({ keys: [ecJwk] }))
  assert(ecJwks !== null, 'valid EC JWKS parse')
  const validEs = await signCompact(
    JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: 'test-ec-key' }),
    validPayload, ecPair.privateKey, { name: 'ECDSA', hash: 'SHA-256' },
  )
  await check('valid ES256', verifyJwt(validEs, { jwks: ecJwks, nowSeconds: NOW }))
  const unknownKidEs = await signCompact(
    JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: 'unknown-ec-key' }),
    validPayload, ecPair.privateKey, { name: 'ECDSA', hash: 'SHA-256' },
  )
  await check('ES256 exact kid', !(await verifyJwt(unknownKidEs, { jwks: ecJwks, nowSeconds: NOW })))

  const rsaPair = await crypto.subtle.generateKey({
    name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256',
  }, true, ['sign', 'verify']) as CryptoKeyPair
  const rsaPublic = await crypto.subtle.exportKey('jwk', rsaPair.publicKey)
  const rsaJwk = {
    ...rsaPublic, kid: 'test-rsa-key', use: 'sig', key_ops: ['verify'], alg: 'RS256', ext: true,
  }
  const rsaJwks = parseJwks(JSON.stringify({ keys: [rsaJwk] }))
  assert(rsaJwks !== null, 'valid RSA JWKS parse')
  const validRs = await signCompact(
    JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'test-rsa-key' }),
    validPayload, rsaPair.privateKey, 'RSASSA-PKCS1-v1_5',
  )
  await check('valid RS256', verifyJwt(validRs, { jwks: rsaJwks, nowSeconds: NOW }))

  const mirroredSecret = encodeBase64Url(secret)
  const hybridJwks = parseJwks(JSON.stringify({
    keys: [ecJwk, { kty: 'oct', alg: 'HS256', k: mirroredSecret }],
  }))
  assert(hybridJwks !== null, 'valid hybrid JWKS parse')
  await check('hybrid configuration coherence', isJwtConfigurationValid(secret, hybridJwks))
  await check('hybrid configuration mismatch', !isJwtConfigurationValid(`${secret}x`, hybridJwks))

  const expired = await signCompact(
    JSON.stringify({ alg: 'HS256', typ: 'JWT' }),
    JSON.stringify({ exp: NOW }), hsKey, 'HMAC',
  )
  await check('expired exp', !(await verifyJwt(expired, { jwtSecret: secret, nowSeconds: NOW })))
  const missingExp = await signCompact(
    JSON.stringify({ alg: 'HS256', typ: 'JWT' }), JSON.stringify({ role: 'anon' }), hsKey, 'HMAC',
  )
  await check('missing exp', !(await verifyJwt(missingExp, { jwtSecret: secret, nowSeconds: NOW })))
  const future = await signCompact(
    JSON.stringify({ alg: 'HS256', typ: 'JWT' }),
    JSON.stringify({ nbf: NOW + 1 }), hsKey, 'HMAC',
  )
  await check('future nbf', !(await verifyJwt(future, { jwtSecret: secret, nowSeconds: NOW })))
  const stringExp = await signCompact(
    JSON.stringify({ alg: 'HS256', typ: 'JWT' }),
    JSON.stringify({ exp: String(NOW + 60) }), hsKey, 'HMAC',
  )
  await check('numeric date type', !(await verifyJwt(stringExp, { jwtSecret: secret, nowSeconds: NOW })))
  const duplicateExp = await signCompact(
    JSON.stringify({ alg: 'HS256', typ: 'JWT' }),
    `{"exp":${NOW + 60},"exp":${NOW + 120}}`, hsKey, 'HMAC',
  )
  await check('duplicate payload key', !(await verifyJwt(duplicateExp, {
    jwtSecret: secret, nowSeconds: NOW,
  })))
  const duplicateAlg = await signCompact(
    '{"alg":"HS256","alg":"HS256","typ":"JWT"}', validPayload, hsKey, 'HMAC',
  )
  await check('duplicate header key', !(await verifyJwt(duplicateAlg, {
    jwtSecret: secret, nowSeconds: NOW,
  })))
  const extraHeader = await signCompact(
    JSON.stringify({ alg: 'HS256', typ: 'JWT', crit: ['b64'] }), validPayload, hsKey, 'HMAC',
  )
  await check('unsupported protected header', !(await verifyJwt(extraHeader, {
    jwtSecret: secret, nowSeconds: NOW,
  })))
  const hsWithKid = await signCompact(
    JSON.stringify({ alg: 'HS256', typ: 'JWT', kid: 'misleading' }), validPayload, hsKey, 'HMAC',
  )
  await check('HS256 kid confusion', !(await verifyJwt(hsWithKid, {
    jwtSecret: secret, nowSeconds: NOW,
  })))
  const algorithmConfusion = await signCompact(
    JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: 'test-ec-key' }), validPayload, hsKey, 'HMAC',
  )
  await check('algorithm confusion', !(await verifyJwt(algorithmConfusion, {
    jwtSecret: secret, jwks: ecJwks, nowSeconds: NOW,
  })))

  const parts = validHs.split('.')
  const changedSignature = `${parts[0]}.${parts[1]}.${parts[2]![0] === 'A' ? 'B' : 'A'}${parts[2]!.slice(1)}`
  await check('tampered signature', !(await verifyJwt(changedSignature, {
    jwtSecret: secret, nowSeconds: NOW,
  })))
  await check('compact segment count', !(await verifyJwt('a.b', {
    jwtSecret: secret, nowSeconds: NOW,
  })))
  await check('base64url padding', !(await verifyJwt(`${parts[0]}=.${parts[1]}.${parts[2]}`, {
    jwtSecret: secret, nowSeconds: NOW,
  })))
  await check('token size bound', !(await verifyJwt(`a.${'a'.repeat(25 * 1024)}.a`, {
    jwtSecret: secret, nowSeconds: NOW,
  })))

  await check('private JWK rejected', parseJwks(JSON.stringify({
    keys: [{ ...ecJwk, d: encodeBase64Url(new Uint8Array(32)) }],
  })) === null)
  await check('wrong JWK algorithm rejected', parseJwks(JSON.stringify({
    keys: [{ ...ecJwk, alg: 'RS256' }],
  })) === null)
  await check('short RSA modulus rejected', parseJwks(JSON.stringify({
    keys: [{ ...rsaJwk, n: encodeBase64Url(new Uint8Array(32).fill(1)) }],
  })) === null)
  await check('duplicate asymmetric kid rejected', parseJwks(JSON.stringify({
    keys: [ecJwk, { ...rsaJwk, kid: 'test-ec-key' }],
  })) === null)
  await check('duplicate JWKS field rejected', parseJwks('{"keys":[],"keys":[]}') === null)
  await check('JWKS size bound', parseJwks(JSON.stringify({ keys: [], pad: 'x'.repeat(65 * 1024) })) === null)

  await check('exact bearer accepted', extractBearerToken(`Bearer ${validHs}`) === validHs)
  for (const header of [null, `bearer ${validHs}`, `Bearer  ${validHs}`, `Bearer ${validHs} extra`]) {
    await check('malformed bearer rejected', extractBearerToken(header) === null)
  }
  for (const path of ['/hello', '/a', `/${'a'.repeat(63)}`, '/service_name-9']) {
    await check('bounded function path accepted', serviceNameFromPath(path) !== null)
  }
  for (const path of [
    '', '/', '/hello/', '/hello/extra', '//hello', '/../hello', '/%2e%2e',
    '/hello%2Fextra', '/hello%5cextra', '/main', '/jwt-test', '/Hello', '/-hello',
    `/${'a'.repeat(64)}`,
  ]) {
    await check('unsafe function path rejected', serviceNameFromPath(path) === null)
  }
  return passed
}

const result = runTests()

Deno.serve(async (request: Request) => {
  if (request.method !== 'GET' || new URL(request.url).pathname !== '/run') {
    return new Response('{"ok":false}', { status: 404, headers: { 'Content-Type': 'application/json' } })
  }
  try {
    const passed = await result
    return new Response(JSON.stringify({ ok: true, passed }), {
      status: 200, headers: { 'Content-Type': 'application/json' },
    })
  } catch (error) {
    const reason = error instanceof Error ? error.message : 'unknown_test_failure'
    console.error(`jwt self-test failed: ${reason}`)
    return new Response(JSON.stringify({ ok: false, reason }), {
      status: 500, headers: { 'Content-Type': 'application/json' },
    })
  }
})
