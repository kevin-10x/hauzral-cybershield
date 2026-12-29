import { describe, expect, it, vi } from 'vitest'
import { identityRequest, ApiError } from './identityApi'
const json = (body:unknown,status=200)=>new Response(JSON.stringify(body),{status})

describe('identity API client',()=>{
  it('sends CSRF header and same-origin credentials for mutations',async()=>{
    const transport=vi.fn().mockResolvedValue(json({status:'ok'}))
    await identityRequest('/auth/refresh',{method:'POST'},undefined,transport)
    expect(transport).toHaveBeenCalledWith('/api/v1/auth/refresh',expect.objectContaining({
      method:'POST',credentials:'same-origin',cache:'no-store',
      headers:expect.objectContaining({'X-CS-Request':'1'})
    }))
  })
  it('sends access token only in Authorization',async()=>{
    const transport=vi.fn().mockResolvedValue(json({id:'account'}))
    await identityRequest('/auth/me',{},'ephemeral-access-token',transport)
    expect(transport.mock.calls[0][0]).toBe('/api/v1/auth/me')
    expect(transport.mock.calls[0][1].headers.Authorization).toBe('Bearer ephemeral-access-token')
    expect(transport.mock.calls[0][1].body).toBeUndefined()
  })
  it('preserves MFA challenge code',async()=>{
    const transport=vi.fn().mockResolvedValue(json({error:{code:'mfa_required',message:'Enter code'}},401))
    await expect(identityRequest('/auth/login',{method:'POST',body:{}},undefined,transport)).rejects.toMatchObject({status:401,code:'mfa_required'})
  })
  it('maps unavailable identity service to setup guidance',async()=>{
    const transport=vi.fn().mockResolvedValue(json({error:{code:'http_503'}},503))
    await expect(identityRequest('/auth/refresh',{method:'POST'},undefined,transport)).rejects.toThrow('Identity service is unavailable')
  })
  it('supports empty 204 and reports network failure',async()=>{
    expect(await identityRequest('/auth/logout',{method:'POST'},undefined,vi.fn().mockResolvedValue(new Response(null,{status:204})))).toBeUndefined()
    await expect(identityRequest('/auth/me',{},undefined,vi.fn().mockRejectedValue(new Error('down')))).rejects.toBeInstanceOf(ApiError)
  })
})
