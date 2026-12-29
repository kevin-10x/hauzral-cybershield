export type EndpointStatus = 'online'|'offline'|'never_seen'|'revoked'|'credential_expired'|'authorization_invalid'
export type EnrollmentStatus = 'pending'|'consumed'|'revoked'|'expired'|'authorization_invalid'
export interface Endpoint {
  id:string; organization_id:string; asset_id:string; asset_name:string; asset_version:number; authorization_id:string; enrollment_id:string
  enrolled_at:string; credential_expires_at:string; agent_version:string; platform:'linux'|'windows'|'macos'|'other'
  last_seen:string|null; last_sequence:number; revoked_at:string|null; revoked_by:string|null; revocation_reason:string|null; version:number; status:EndpointStatus
}
export interface Enrollment {id:string;organization_id:string;asset_id:string;asset_name:string;asset_version:number;authorization_id:string;issued_by:string;issued_at:string;expires_at:string;consumed_at:string|null;revoked_at:string|null;revoked_by:string|null;revocation_reason:string|null;version:number;status:EnrollmentStatus}
export interface EnrollmentCreated extends Enrollment {enrollment_token:string}
export interface EndpointSummary {organization_id:string;generated_at:string;enrolled:number;online:number;offline:number;never_seen:number;authorization_invalid:number;credential_expired:number;revoked:number;pending_enrollments:number;online_window_seconds:120}
export interface EligibleApproval {asset_id:string;asset_name:string;asset_version:number;authorization_id:string;evidence_reference:string;expires_at:string}
export interface Page<T>{items:T[];offset:number;has_more:boolean}
export const statusLabel=(value:EndpointStatus|EnrollmentStatus)=>({online:'Online',offline:'Offline',never_seen:'Awaiting heartbeat',revoked:'Revoked',credential_expired:'Credential expired',authorization_invalid:'Authorization invalid',pending:'Pending',consumed:'Consumed',expired:'Expired'})[value]
export function endpointQuery(search:string,limit:number,offset:number){const params=new URLSearchParams({limit:String(limit),offset:String(offset)});if(search.trim())params.set('search',search.trim());return params.toString()}
