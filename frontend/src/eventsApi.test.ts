import { describe, expect, it } from 'vitest'
import { defaultEventFilters,eventLabel,eventQuery,eventTypes } from './eventsApi'

describe('Event ingestion console',()=>{
  it('exposes only approved synthetic event types',()=>{expect(eventTypes.length).toBe(6);expect(eventTypes.every(t=>eventLabel(t).length>0)).toBe(true)})
  it('omits unused filters and preserves pagination',()=>expect(eventQuery(defaultEventFilters,25,50)).toBe('limit=25&offset=50'))
  it('encodes the literal asset search and bounded filters',()=>{const params=new URLSearchParams(eventQuery({search:'  A & B  ',event_type:'integrity_test_failed',severity:'warning',hours:'168'},25,0));expect(params.get('search')).toBe('A & B');expect(params.get('event_type')).toBe('integrity_test_failed');expect(params.get('severity')).toBe('warning');expect(params.get('hours')).toBe('168')})
})
