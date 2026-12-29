export const networkTypes=['flow_sample','dns_sample','tls_sample','policy_test_failed'] as const
export const transports=['tcp','udp','icmp'] as const
export const directions=['ingress','egress','internal'] as const
export type NetworkType=typeof networkTypes[number]
export type Transport=typeof transports[number]
export type Direction=typeof directions[number]
export type NetworkSourceStatus='ready'|'revoked'|'credential_expired'|'authorization_invalid'
export interface NetworkSource {id:string;organization_id:string;asset_id:string;asset_name:string;asset_version:number;authorization_id:string;name:string;issued_by:string;issued_at:string;credential_expires_at:string;revoked_at:string|null;revoked_by:string|null;revocation_reason:string|null;version:number;status:NetworkSourceStatus;mode:'synthetic_fixture'}
export interface SourceCreated extends NetworkSource {credential:string}
export interface NetworkEvent {id:string;organization_id:string;asset_id:string;asset_name:string;source_id:string;source_name:string;client_event_id:string;event_type:NetworkType;transport:Transport;direction:Direction;severity:'info'|'warning';sample_count:number;received_at:string;synthetic:true}
export interface NetworkSummary {organization_id:string;generated_at:string;sources:number;ready_sources:number;stored:number;last_24h:number;warning:number;tcp:number;udp:number;icmp:number;synthetic_samples:number;purge_eligible:number;source_limit:100;storage_limit:10000;retention_days:30;live_capture:false}
export interface NetworkFilters {search:string;event_type:NetworkType|'';transport:Transport|'';direction:Direction|'';severity:'info'|'warning'|'';hours:'24'|'168'|'720'|'';source_id:string}
export const defaultNetworkFilters:NetworkFilters={search:'',event_type:'',transport:'',direction:'',severity:'',hours:'',source_id:''}
export function networkQuery(filters:NetworkFilters,limit:number,offset:number) {
  const params=new URLSearchParams({limit:String(limit),offset:String(offset)})
  for(const [key,value] of Object.entries(filters))if(value.trim())params.set(key,value.trim())
  return params.toString()
}
export const networkLabel=(kind:NetworkType)=>({flow_sample:'Flow sample',dns_sample:'DNS metadata sample',tls_sample:'TLS metadata sample',policy_test_failed:'Network policy test failed'})[kind]
export const networkStatus=(status:NetworkSourceStatus)=>({ready:'Ready for fixtures',revoked:'Revoked',credential_expired:'Credential expired',authorization_invalid:'Authorization invalid'})[status]
