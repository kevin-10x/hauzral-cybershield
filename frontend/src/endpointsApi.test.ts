import {describe,expect,it} from 'vitest'
import {endpointQuery,statusLabel} from './endpointsApi'
import {telemetryValue} from './workspaceApi'
describe('Endpoint presentation',()=>{
 it('does not equate enrollment to online',()=>expect(statusLabel('never_seen')).toBe('Awaiting heartbeat'))
 it('distinguishes blocked and expired credentials',()=>{expect(statusLabel('authorization_invalid')).toBe('Authorization invalid');expect(statusLabel('credential_expired')).toBe('Credential expired')})
 it('keeps actual zero distinct from unknown restricted connectivity',()=>{expect(telemetryValue({status:'heartbeat_only',count:0})).toBe('0');expect(telemetryValue({status:'restricted',count:null})).toBe('—')})
 it('preserves literal search and bounded pagination parameters',()=>{const params=new URLSearchParams(endpointQuery('agent% & test',15,30));expect(params.get('search')).toBe('agent% & test');expect(params.get('limit')).toBe('15');expect(params.get('offset')).toBe('30')})
})
