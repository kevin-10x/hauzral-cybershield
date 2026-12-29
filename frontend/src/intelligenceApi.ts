export type SourceFamily='endpoint'|'network'
export type IndicatorStatus='active'|'expired'|'disabled'|'superseded'
export type SourceKind='lab_catalog'|'lab_review'
export interface CatalogEntry {fixture_type:string;title:string;source_family:SourceFamily;event_type:string;severity:'info'|'warning'}
export interface Indicator extends CatalogEntry {id:string;organization_id:string;revision:number;source_kind:SourceKind;source_reference:string;enabled:boolean;valid_days:number;created_by:string;created_at:string;expires_at:string;status:IndicatorStatus;synthetic:true}
export interface Match extends CatalogEntry {id:string;organization_id:string;indicator_id:string;indicator_revision:number;source_kind:SourceKind;source_reference:string;asset_id:string;asset_name:string;asset_version:number;authorization_id:string;source_id:string;event_id:string;received_at:string;matched_at:string;matched_by:string;retained:boolean;synthetic:true}
export interface Summary {organization_id:string;generated_at:string;indicators:number;active:number;expired:number;disabled:number;matches:number;endpoint_matches:number;network_matches:number;warning_matches:number;revision_limit:10;match_limit:1000;run_limit:100;live_feeds:false}
export interface Evaluation {organization_id:string;evaluated_at:string;range_start:string;active_indicators:number;eligible_events:number;existing_matches:number;created_matches:number;remaining_candidates:number;quota_reached:boolean}
export interface Filters {search:string;source_family:SourceFamily|'';severity:'info'|'warning'|'';fixture_type:string}
export const defaultFilters:Filters={search:'',source_family:'',severity:'',fixture_type:''}
export const referenceValid=(value:string)=>/^LAB-[A-Z0-9][A-Z0-9-]{0,55}$/.test(value)&&!value.includes('\n')&&!value.includes('\r')
export const statusLabel=(status:IndicatorStatus)=>({active:'Active',expired:'Expired',disabled:'Disabled',superseded:'Superseded'})[status]
export const sourceLabel=(source:SourceKind)=>source==='lab_catalog'?'Lab catalog':'Manual lab review'
export function matchQuery(filters:Filters,limit:number,offset:number){
  const params=new URLSearchParams({limit:String(limit),offset:String(offset)})
  for(const [key,value] of Object.entries(filters))if(value.trim())params.set(key,value.trim())
  return params.toString()
}
