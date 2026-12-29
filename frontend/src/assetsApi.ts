export const categories = ['workstation','server','mobile','network_device','cloud_service','application','other'] as const
export const environments = ['production','staging','development','test','other'] as const
export const scopes = ['inventory_review','endpoint_telemetry','passive_network_monitoring','vulnerability_assessment'] as const
export type Category = typeof categories[number]
export type Environment = typeof environments[number]
export type Scope = typeof scopes[number]
export type AssetState = 'registered' | 'archived'
export type ApprovalStatus = 'active'|'scheduled'|'expired'|'revoked'|'superseded'|'archived'
export type AssetApprovalStatus = 'documented'|'scheduled'|'none'|'archived'
export interface AssetInput { name:string; category:Category; environment:Environment; owner_reference:string; hostname:string|null; ip_address:string|null }
export interface Asset extends AssetInput { id:string; organization_id:string; state:AssetState; version:number; created_by:string; created_at:string; updated_at:string; archived_at:string|null; authorization_status:AssetApprovalStatus; monitoring_status:'not_connected' }
export interface AssetPage {items:Asset[];offset:number;has_more:boolean}
export interface InventorySummary {organization_id:string;generated_at:string;registered:number;documented:number;archived:number;monitoring_status:'not_connected'}
export interface Approval { id:string; organization_id:string; asset_id:string; asset_version:number; asset_name:string; target_hostname:string|null; target_ip_address:string|null; scope:Scope; purpose:string; evidence_reference:string; approved_by:string; valid_from:string; expires_at:string; created_at:string; version:number; revoked_at:string|null; revoked_by:string|null; revocation_reason:string|null; status:ApprovalStatus }
export interface ApprovalPage {items:Approval[];offset:number;has_more:boolean}
export const label=(value:string)=>value.replaceAll('_',' ').replace(/^./,c=>c.toUpperCase())
export const approvalLabel=(status:AssetApprovalStatus|ApprovalStatus)=>status==='none'?'Not documented':status==='documented'?'Documented':label(status)
export const optionalText=(value:string)=>value.trim()||null
export const dateInputUTC=(date:Date)=>date.toISOString().slice(0,16)
export function utcDate(value:string) {
  if (!value) throw new Error('Choose a valid UTC date and time.')
  const date=new Date(value+'Z')
  if (Number.isNaN(date.getTime())) throw new Error('Choose a valid UTC date and time.')
  return date.toISOString()
}
export function assetQuery(search:string,state:AssetState|'all',category:Category|'',limit:number,offset:number) {
  const query=new URLSearchParams({state,limit:String(limit),offset:String(offset)})
  if(search.trim())query.set('search',search.trim())
  if(category)query.set('category',category)
  return query.toString()
}

export function assetTimestamp(value:string) {
  try {return new Intl.DateTimeFormat(undefined,{year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',timeZone:'UTC',timeZoneName:'short'}).format(new Date(value))}
  catch {return value}
}
