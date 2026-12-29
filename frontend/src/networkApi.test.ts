import { describe,expect,it } from 'vitest'
import { defaultNetworkFilters,networkQuery,networkLabel,networkStatus } from './networkApi'
describe('network telemetry query and honest fixture labels',()=>{
  it('does not invent a filter',()=>expect(networkQuery(defaultNetworkFilters,15,0)).toBe('limit=15&offset=0'))
  it('encodes literal search and all bounded filters',()=>{
    const p=new URLSearchParams(networkQuery({search:' lab & % ',transport:'udp',direction:'egress',severity:'warning',hours:'24',event_type:'dns_sample',source_id:'test-id'},15,30))
    expect(p.get('search')).toBe('lab & %');expect(p.get('transport')).toBe('udp');expect(p.get('direction')).toBe('egress');expect(p.get('severity')).toBe('warning');expect(p.get('hours')).toBe('24');expect(p.get('event_type')).toBe('dns_sample');expect(p.get('source_id')).toBe('test-id');expect(p.get('offset')).toBe('30')
  })
  it('labels approved sources as ready, never online',()=>expect(networkStatus('ready')).toBe('Ready for fixtures'))
  it('labels warning as synthetic policy failure',()=>expect(networkLabel('policy_test_failed')).toBe('Network policy test failed'))
})
