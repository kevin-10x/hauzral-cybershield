import type { EventType, Severity } from './eventsApi'

export type Priority = 'low'|'medium'|'high'
export type AlertState = 'open'|'acknowledged'|'resolved'
export interface RuleInput {
  name:string;event_type:EventType|null;event_severity:Severity|null;window_minutes:5|15|60;
  threshold:number;alert_severity:Priority;enabled:boolean
}
export interface DetectionRule extends RuleInput {id:string;organization_id:string;revision:number;created_by:string;created_at:string;synthetic:true}
export interface RuleHistory {rule_id:string;organization_id:string;current_version:number;revisions:DetectionRule[]}
export interface EvaluationResult {organization_id:string;evaluated_at:string;range_start:string;enabled_rules:number;scanned_events:number;matched_windows:number;existing_alerts:number;created_alerts:number;more_pending:boolean;quota_reached:boolean}
export interface Alert {id:string;organization_id:string;asset_id:string;asset_name:string;rule_id:string;rule_version:number;rule_name:string;severity:Priority;threshold:number;bucket_start:string;bucket_end:string;matched_count:number;created_at:string;evaluated_by:string;state:AlertState;version:number;acknowledged_at:string|null;acknowledged_by:string|null;resolved_at:string|null;resolved_by:string|null;synthetic:true}
export interface Evidence {event_id:string;agent_id:string;event_type:EventType;severity:Severity;received_at:string;retained:boolean}
export interface AlertDetail extends Alert {evidence:Evidence[]}
export interface AlertSummary {organization_id:string;generated_at:string;total:number;open:number;acknowledged:number;resolved:number;high_unresolved:number;enabled_rules:number;alert_limit:1000;rule_limit:25}
export interface Page<T>{items:T[];offset:number;has_more:boolean}
export interface AlertFilters {search:string;state:AlertState|'';severity:Priority|''}
export const defaultFilters:AlertFilters={search:'',state:'',severity:''}
export const defaultRule:RuleInput={name:'',event_type:'integrity_test_failed',event_severity:'warning',window_minutes:5,threshold:1,alert_severity:'medium',enabled:true}
export const alertStateLabel=(state:AlertState)=>({open:'Open',acknowledged:'Acknowledged',resolved:'Resolved'})[state]
export const priorityLabel=(priority:Priority)=>({low:'Low',medium:'Medium',high:'High'})[priority]
export function rulePayload(rule:RuleInput):RuleInput{
  return {name:rule.name.trim(),event_type:rule.event_type,event_severity:rule.event_severity,window_minutes:rule.window_minutes,threshold:rule.threshold,alert_severity:rule.alert_severity,enabled:rule.enabled}
}
export function ruleCompatible(rule:RuleInput){
  return !!(rule.event_type||rule.event_severity)&&(!rule.event_type||!rule.event_severity||(rule.event_type.endsWith('_passed')?'info':'warning')===rule.event_severity)
}
export function alertQuery(filters:AlertFilters,limit:number,offset:number){
  const params=new URLSearchParams({limit:String(limit),offset:String(offset)})
  if(filters.search.trim())params.set('search',filters.search.trim())
  if(filters.state)params.set('state',filters.state)
  if(filters.severity)params.set('severity',filters.severity)
  return params.toString()
}
