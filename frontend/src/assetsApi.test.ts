import {describe,expect,it} from 'vitest'
import {approvalLabel,assetQuery,dateInputUTC,optionalText,utcDate} from './assetsApi'
import {telemetryValue} from './workspaceApi'
describe('Asset inventory presentation',()=>{
  it('escapes literal search terms',()=>{const q=new URLSearchParams(assetQuery('host%&name','registered','server',20,0));expect(q.get('search')).toBe('host%&name');expect(q.get('category')).toBe('server')})
  it('omits empty optional search',()=>expect(new URLSearchParams(assetQuery(' ','all','',20,20)).get('search')).toBeNull())
  it('separates recorded permission from actual monitoring',()=>expect(approvalLabel('documented')).toBe('Documented'))
  it('preserves true measured zero and unknown restricted count',()=>{expect(telemetryValue({status:'inventory_only',count:0})).toBe('0');expect(telemetryValue({status:'restricted',count:null})).toBe('—')})
  it('uses explicit UTC date conversion',()=>{expect(utcDate('2026-12-28T10:00')).toBe('2026-12-28T10:00:00.000Z');expect(dateInputUTC(new Date('2026-12-28T10:00:00Z'))).toBe('2026-12-28T10:00')})
  it('normalizes optional fields and handles invalid dates',()=>{expect(optionalText(' ')).toBeNull();expect(optionalText(' host ')).toBe('host');expect(()=>utcDate('invalid')).toThrow()})
})
