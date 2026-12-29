import { describe, expect, it, vi } from 'vitest'
import { databaseLabel, getSystemStatus } from './api'

const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status })
const health = { status: 'ok', service: 'cybershield-api', version: '0.1.0' }

describe('system status', () => {
  it('reports connected only after successful readiness', async () => {
    const fetcher = vi.fn().mockResolvedValueOnce(json(health))
      .mockResolvedValueOnce(json({ status: 'ready', database: 'connected' }))
    expect(await getSystemStatus(fetcher)).toMatchObject({ api: 'online', database: 'connected' })
  })
  it('distinguishes an unconfigured database from a down API', async () => {
    const fetcher = vi.fn().mockResolvedValueOnce(json(health))
      .mockResolvedValueOnce(json({ status: 'not_ready', database: 'not_configured' }, 503))
    expect(await getSystemStatus(fetcher)).toMatchObject({ api: 'online', database: 'not_configured' })
  })
  it('fails closed when health response is unrecognized', async () => {
    const fetcher = vi.fn().mockResolvedValueOnce(json({ status: 'ok' }))
    expect(await getSystemStatus(fetcher)).toMatchObject({ api: 'offline', database: 'unknown' })
  })
  it('reports API offline on network error', async () => {
    const fetcher = vi.fn().mockRejectedValue(new Error('network error'))
    expect(await getSystemStatus(fetcher)).toMatchObject({ api: 'offline', database: 'unknown' })
  })
  it('keeps API online if readiness fails', async () => {
    const fetcher = vi.fn().mockResolvedValueOnce(json(health)).mockRejectedValueOnce(new Error('timeout'))
    expect(await getSystemStatus(fetcher)).toMatchObject({ api: 'online', database: 'unknown' })
  })
  it('labels unavailable database accurately', () => {
    expect(databaseLabel('unavailable')).toBe('Unavailable')
  })
})
