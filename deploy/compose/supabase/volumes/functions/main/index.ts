import {
  extractBearerToken,
  isJwtConfigurationValid,
  parseJwks,
  verifyJwt,
} from './jwt.ts'
import { serviceNameFromPath } from './routing.ts'

console.log('main function started')

const JWT_SECRET = Deno.env.get('JWT_SECRET')
const SUPABASE_JWKS = parseJwks(Deno.env.get('SUPABASE_JWKS'))
const VERIFY_JWT = Deno.env.get('VERIFY_JWT') === 'true'
const FUNCTIONS_ROOT = '/home/deno/functions'

if (VERIFY_JWT && !isJwtConfigurationValid(JWT_SECRET, SUPABASE_JWKS)) {
  throw new Error('JWT verification configuration is invalid')
}

async function isValidHybridJWT(jwt: string): Promise<boolean> {
  return await verifyJwt(jwt, { jwtSecret: JWT_SECRET, jwks: SUPABASE_JWKS })
}

function functionUnavailable(status = 404): Response {
  return new Response(JSON.stringify({ msg: 'Function unavailable' }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

async function resolveServicePath(pathname: string): Promise<string | null> {
  const serviceName = serviceNameFromPath(pathname)
  if (serviceName === null) return null
  const servicePath = `${FUNCTIONS_ROOT}/${serviceName}`
  try {
    if (await Deno.realPath(servicePath) !== servicePath) return null
    const directory = await Deno.lstat(servicePath)
    const entrypoint = await Deno.lstat(`${servicePath}/index.ts`)
    if (!directory.isDirectory || directory.isSymlink || !entrypoint.isFile || entrypoint.isSymlink) return null
    return servicePath
  } catch {
    return null
  }
}

Deno.serve(async (req: Request) => {
  if (req.method !== 'OPTIONS' && VERIFY_JWT) {
    const token = extractBearerToken(req.headers.get('authorization'))
    if (token === null || !await isValidHybridJWT(token)) {
      return new Response(JSON.stringify({ msg: 'Invalid JWT' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      })
    }
  }

  const url = new URL(req.url)
  const servicePath = await resolveServicePath(url.pathname)
  if (servicePath === null) return functionUnavailable()

  const memoryLimitMb = 150
  const workerTimeoutMs = 1 * 60 * 1000
  const noModuleCache = false
  const importMapPath = null
  const envVarsObj = Deno.env.toObject()
  const envVars = Object.keys(envVarsObj).map((k) => [k, envVarsObj[k]])

  try {
    const worker = await EdgeRuntime.userWorkers.create({
      servicePath,
      memoryLimitMb,
      workerTimeoutMs,
      noModuleCache,
      importMapPath,
      envVars,
    })
    return await worker.fetch(req)
  } catch {
    console.error('function worker unavailable')
    return functionUnavailable(500)
  }
})
