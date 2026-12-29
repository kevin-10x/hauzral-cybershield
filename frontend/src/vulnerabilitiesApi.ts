export const severities=['critical','high','medium','low'] as const
export const states=['open','in_progress','remediated','closed'] as const
export type Severity=typeof severities[number]
export type FindingState=typeof states[number]
export type Action='start'|'record_remediated'|'close'
export interface CatalogEntry {fixture_type:string;title:string;severity:Severity;target_days:number;guidance:string}
export interface Assessment {id:string;organization_id:string;asset_id:string;asset_name:string;asset_version:number;authorization_id:string;evidence_reference:string;created_by:string;created_at:string;finding_count:number;closed_count:number;authorization_current:boolean;synthetic:true}
export interface Finding {id:string;organization_id:string;assessment_id:string;asset_id:string;asset_name:string;asset_version:number;authorization_id:string;fixture_type:string;title:string;severity:Severity;guidance:string;due_at:string;created_at:string;version:number;state:FindingState;overdue:boolean;authorization_current:boolean;synthetic:true}
export interface Revision {revision:number;state:FindingState;recorded_by:string;recorded_at:string;note:string}
export interface FindingDetail extends Finding {history:Revision[]}
export interface Summary {organization_id:string;generated_at:string;assessments:number;total:number;open:number;in_progress:number;remediated:number;closed:number;overdue:number;critical:number;high:number;medium:number;low:number;purge_eligible:number;assessment_limit:250;finding_limit:1000;retention_days:90;live_assessment:false}
export interface Filters {search:string;severity:Severity|'';state:FindingState|'';fixture_type:string;overdue:''|'true'|'false';assessment_id:string}
export const defaultFilters:Filters={search:'',severity:'',state:'',fixture_type:'',overdue:'',assessment_id:''}
export function findingQuery(filters:Filters,limit:number,offset:number){
  const params=new URLSearchParams({limit:String(limit),offset:String(offset)})
  for(const [key,value] of Object.entries(filters))if(value.trim())params.set(key,value.trim())
  return params.toString()
}
export function nextAction(state:FindingState,manage:boolean,remediate:boolean):Action|null{
  if(state==='open'&&remediate)return 'start'
  if(state==='in_progress'&&remediate)return 'record_remediated'
  if(state==='remediated'&&manage)return 'close'
  return null
}
export const actionLabel:Record<Action,string>={start:'Start remediation',record_remediated:'Record remediation',close:'Close finding'}
export const unclosed=(stats:Summary)=>stats.open+stats.in_progress+stats.remediated
