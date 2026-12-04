const serviceNamePattern = /^[a-z0-9][a-z0-9_-]{0,62}$/
const reservedServiceNames = new Set(['main', 'jwt-test'])

export function serviceNameFromPath(pathname: string): string | null {
  if (!pathname.startsWith('/') || pathname.indexOf('/', 1) !== -1) return null
  const serviceName = pathname.slice(1)
  if (!serviceNamePattern.test(serviceName) || reservedServiceNames.has(serviceName)) return null
  return serviceName
}
