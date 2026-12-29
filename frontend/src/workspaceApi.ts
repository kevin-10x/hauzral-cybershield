export type WindowDays = 7 | 30 | 90
export type WindowSelection = WindowDays | 'default'
export type Theme = 'dark' | 'light' | 'system'
export interface OrgSettings { organization_id: string; timezone: string; dashboard_window_days: WindowDays; version: number; updated_at: string | null }
export interface MemberPreferences { organization_id: string; user_id: string; theme: Theme; in_app_notifications: boolean; email_digest: boolean; version: number; updated_at: string | null; notification_delivery_enabled: false }
export interface IdentityPosture { total_members: number; active_members: number; mfa_enabled_members: number; mfa_coverage_percent: number | null; privileged_members: number; privileged_without_mfa: number; pending_invitations: number }
export interface ActivityEvent { id: string; action: string; actor_name: string | null; occurred_at: string }
export interface ActivityPoint { day: string; count: number }
export interface IdentityActivity { event_count: number; series: ActivityPoint[]; recent: ActivityEvent[] }
export interface TelemetryModule { status: 'not_connected'; count: null }
export type AlertModule = {status:'synthetic_alerts';count:number}|{status:'restricted';count:null}
export type EventModule = {status:'synthetic_only';count:number}|{status:'restricted';count:null}
export type EndpointModule = {status:'heartbeat_only';count:number}|{status:'restricted';count:null}
export type InventoryModule = {status: 'inventory_only';count:number}|{status:'restricted';count:null}
export interface DashboardSummary { organization_id: string; organization_name: string; generated_at: string; timezone: string; window_days: WindowDays; window_start: string; posture: IdentityPosture | null; activity: IdentityActivity | null; telemetry: {assets:InventoryModule;endpoints:EndpointModule;events:EventModule;network:EventModule;threats:AlertModule;incidents:TelemetryModule;vulnerabilities:EventModule;intelligence:EventModule} }
export interface AuditPage { items: ActivityEvent[]; offset: number; has_more: boolean }

export function windowQuery(days: WindowSelection) { return days === 'default' ? '' : 'window_days=' + days }
export function windowSelection(value: string): WindowSelection { return value === '7' ? 7 : value === '30' ? 30 : value === '90' ? 90 : 'default' }
export function actionLabel(action: string) {
  const words = action.replace(/[._:-]+/g, ' ').trim()
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : 'Unknown activity'
}
export function formatTimestamp(value: string, timezone: string) {
  try { return new Intl.DateTimeFormat(undefined, { month:'short', day:'numeric', hour:'2-digit', minute:'2-digit', timeZone:timezone, timeZoneName:'short' }).format(new Date(value)) }
  catch { return value }
}
export function formatDay(day: string) {
  return new Intl.DateTimeFormat(undefined,{month:'short',day:'numeric',timeZone:'UTC'}).format(new Date(day+'T00:00:00Z'))
}
export const telemetryValue = (module: TelemetryModule | InventoryModule | EndpointModule | EventModule | AlertModule) => module.count === null ? '—' : String(module.count)
export const resolvedTheme = (theme: Theme, systemDark: boolean) => theme === 'system' ? (systemDark ? 'dark' : 'light') : theme
