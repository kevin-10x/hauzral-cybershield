export type DatabaseState = 'connected' | 'not_configured' | 'unavailable'
export type SystemStatus = {
  api: 'online' | 'offline'
  database: DatabaseState | 'unknown'
  version: string | null
  checkedAt: Date
}

type Fetcher = typeof fetch

export async function getSystemStatus(fetcher: Fetcher = fetch): Promise<SystemStatus> {
  const checkedAt = new Date()
  const offline: SystemStatus = { api: 'offline', database: 'unknown', version: null, checkedAt }
  try {
    const response = await fetcher('/api/v1/health', { signal: AbortSignal.timeout(5000), cache: 'no-store' })
    if (!response.ok) return offline
    const health = await response.json()
    if (health.status !== 'ok' || health.service !== 'cybershield-api' || typeof health.version !== 'string') {
      return offline
    }
    const online: SystemStatus = { ...offline, api: 'online', version: health.version }
    try {
      const ready = await fetcher('/api/v1/ready', { signal: AbortSignal.timeout(5000), cache: 'no-store' })
      const data = await ready.json()
      if (ready.ok && data.status === 'ready' && data.database === 'connected') {
        return { ...online, database: 'connected' }
      }
      if (ready.status === 503 && data.status === 'not_ready' &&
          (data.database === 'unavailable' || data.database === 'not_configured')) {
        return { ...online, database: data.database }
      }
    } catch {
      // Health has succeeded; readiness failure does not mean the API is offline.
    }
    return online
  } catch {
    return offline
  }
}

export function databaseLabel(state: SystemStatus['database']): string {
  return { connected: 'Connected', not_configured: 'Not configured', unavailable: 'Unavailable', unknown: 'Unknown' }[state]
}
