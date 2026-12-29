import {describe,expect,it} from 'vitest'
import {actionLabel,defaultFilters,findingQuery,nextAction,states} from './vulnerabilitiesApi'
describe('vulnerability dashboard controls',()=>{
  it('does not silently create a filter',()=>expect(findingQuery(defaultFilters,15,0)).toBe('limit=15&offset=0'))
  it('encodes search, severity, state and provenance',()=>{
    const p=new URLSearchParams(findingQuery({...defaultFilters,search:' test % & ',severity:'critical',state:'in_progress',fixture_type:'backup_validation_fixture',overdue:'false',assessment_id:'fixture-id'},15,30))
    expect(p.get('search')).toBe('test % &');expect(p.get('severity')).toBe('critical');expect(p.get('state')).toBe('in_progress');expect(p.get('fixture_type')).toBe('backup_validation_fixture');expect(p.get('overdue')).toBe('false');expect(p.get('assessment_id')).toBe('fixture-id');expect(p.get('offset')).toBe('30')
  })
  it('allows only the next linear workflow step for a manager',()=>expect(states.map(s=>nextAction(s,true,true))).toEqual(['start','record_remediated','close',null]))
  it('permits analyst remediation but not closure',()=>expect(states.map(s=>nextAction(s,false,true))).toEqual(['start','record_remediated',null,null]))
  it('offers no mutation to a reader and labels closure honestly',()=>{expect(states.map(s=>nextAction(s,false,false))).toEqual([null,null,null,null]);expect(actionLabel.close).toBe('Close finding')})
})
