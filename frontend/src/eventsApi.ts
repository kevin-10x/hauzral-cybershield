export const eventTypes = [
  'authentication_test_passed', 'authentication_test_failed',
  'integrity_test_passed', 'integrity_test_failed',
  'policy_test_passed', 'policy_test_failed'
] as const
export type EventType = typeof eventTypes[number]
export type Severity = 'info'|'warning'
export interface SecurityEvent {id:string;organization_id:string;asset_id:string;asset_name:string;agent_id:string;client_event_id:string;event_type:EventType;severity:Severity;received_at:string;synthetic:true}
export interface EventPage {items:SecurityEvent[];offset:number;has_more:boolean}
export interface EventSummary {organization_id:string;generated_at:string;stored:number;info:number;warning:number;last_24h:number;purge_eligible:number;retention_days:30;storage_limit:10000}
export interface PurgeResult {organization_id:string;deleted:number;remaining:number;cutoff:string}
export interface EventFilters {search:string;event_type:EventType|'';severity:Severity|'';hours:''|'24'|'168'|'720'}
export const defaultEventFilters: EventFilters = {search:'',event_type:'',severity:'',hours:''}
export const eventLabel = (type:EventType) => ({
  authentication_test_passed:'Authentication test passed',authentication_test_failed:'Authentication test failed',
  integrity_test_passed:'Integrity test passed',integrity_test_failed:'Integrity test failed',
  policy_test_passed:'Policy test passed',policy_test_failed:'Policy test failed',
})[type]
export function eventQuery(filters:EventFilters,limit:number,offset:number) {
  const params = new URLSearchParams({limit:String(limit),offset:String(offset)})
  if(filters.search.trim())params.set('search',filters.search.trim())
  if(filters.event_type)params.set('event_type',filters.event_type)
  if(filters.severity)params.set('severity',filters.severity)
  if(filters.hours)params.set('hours',filters.hours)
  return params.toString()
}
