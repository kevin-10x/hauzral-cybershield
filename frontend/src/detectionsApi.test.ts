import {describe,expect,it} from 'vitest'
import {alertQuery,alertStateLabel,defaultFilters,defaultRule,priorityLabel,ruleCompatible,rulePayload} from './detectionsApi'

describe('Detection workspace',()=>{
  it('rejects ambiguous and incompatible predicates',()=>{
    expect(ruleCompatible(defaultRule)).toBe(true)
    expect(ruleCompatible({...defaultRule,event_type:'integrity_test_passed'})).toBe(false)
    expect(ruleCompatible({...defaultRule,event_type:null,event_severity:null})).toBe(false)
    expect(ruleCompatible({...defaultRule,event_type:null,event_severity:'info'})).toBe(true)
  })
  it('sends only the bounded rule configuration',()=>{
    expect(rulePayload({...defaultRule,name:'  Lab rule ' })).toEqual({...defaultRule,name:'Lab rule'})
  })
  it('preserves pagination and escapes search characters',()=>{
    expect(alertQuery(defaultFilters,25,25)).toBe('limit=25&offset=25')
    const params=new URLSearchParams(alertQuery({search:' A & B ',state:'open',severity:'high'},25,0))
    expect(params.get('search')).toBe('A & B')
    expect(params.get('state')).toBe('open')
  })
  it('labels the alert priority and audited workflow states',()=>{
    expect(priorityLabel('high')).toBe('High')
    expect(alertStateLabel('acknowledged')).toBe('Acknowledged')
  })
})
