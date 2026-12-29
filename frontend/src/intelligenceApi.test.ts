import {describe,expect,it} from 'vitest'
import {defaultFilters,matchQuery,referenceValid,sourceLabel,statusLabel} from './intelligenceApi'
describe('synthetic intelligence UI',()=>{
  it('does not invent match filters',()=>expect(matchQuery(defaultFilters,15,0)).toBe('limit=15&offset=0'))
  it('encodes category, source and literal search',()=>{const p=new URLSearchParams(matchQuery({...defaultFilters,search:' LAB-X & % ',source_family:'network',severity:'warning',fixture_type:'lab_network_policy_review'},15,30));expect(p.get('search')).toBe('LAB-X & %');expect(p.get('source_family')).toBe('network');expect(p.get('severity')).toBe('warning');expect(p.get('fixture_type')).toBe('lab_network_policy_review');expect(p.get('offset')).toBe('30')})
  it('accepts only invented lab references',()=>{expect(referenceValid('LAB-REVIEW-01')).toBe(true);for(const v of ['LAB-','https://example.test','LAB-lower','LAB-A\n','192.0.2.1','LAB-'+('A'.repeat(57))])expect(referenceValid(v)).toBe(false)})
  it('labels provenance and expiry explicitly',()=>{expect(sourceLabel('lab_review')).toBe('Manual lab review');expect(statusLabel('expired')).toBe('Expired');expect(statusLabel('superseded')).toBe('Superseded')})
})
