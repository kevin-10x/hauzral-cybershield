import { useEffect, useState, type FormEvent } from 'react'
import { Globe, LockKeyhole, SlidersHorizontal, UserRound } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useAuth } from './auth'
import { ApiError, errorMessage, type Organization } from './identityApi'
import { type MemberPreferences, type OrgSettings, type Theme, type WindowDays } from './workspaceApi'

function SettingsForm({settings,canManage,reload,onSaved}: {settings:OrgSettings;canManage:boolean;reload:()=>void;onSaved:(data:OrgSettings)=>void}) {
  const {request}=useAuth()
  const [timezone,setTimezone]=useState(settings.timezone), [days,setDays]=useState<WindowDays>(settings.dashboard_window_days)
  const [saving,setSaving]=useState(false), [error,setError]=useState(''), [conflict,setConflict]=useState(false)
  async function save(event:FormEvent) {
    event.preventDefault();setSaving(true);setError('');setConflict(false)
    try {
      const data=await request<OrgSettings>('/organizations/'+settings.organization_id+'/settings',{method:'PATCH',body:{timezone,dashboard_window_days:days,expected_version:settings.version}})
      if(data.organization_id!==settings.organization_id)throw new Error('Unexpected organization response.')
      onSaved(data)
    } catch(e){setError(errorMessage(e));setConflict(e instanceof ApiError&&e.status===409)}
    finally{setSaving(false)}
  }
  return <form onSubmit={save} className="form-stack cc-settings-form">
    <label>Organization time zone<input aria-label="Organization time zone" list="timezone-options" value={timezone} maxLength={100} onChange={e=>setTimezone(e.target.value)} required disabled={!canManage||saving}/><datalist id="timezone-options">{['UTC','Africa/Nairobi','Africa/Johannesburg','Africa/Lagos','Europe/London','America/New_York','Asia/Dubai','Asia/Kolkata'].map(zone=><option value={zone} key={zone}/>)}</datalist><small>Enter an IANA time zone, for example Africa/Nairobi.</small></label>
    <label>Default dashboard range<select value={days} onChange={e=>setDays(Number(e.target.value) as WindowDays)} disabled={!canManage||saving}><option value={7}>Last 7 days</option><option value={30}>Last 30 days</option><option value={90}>Last 90 days</option></select></label>
    {error&&<p className="form-error" role="alert">{error}</p>}
    {conflict&&<button type="button" className="button secondary" onClick={reload}>Reload latest settings</button>}
    {canManage&&<button type="submit" className="button primary" disabled={saving||conflict}>{saving?'Saving…':'Save organization settings'}</button>}
  </form>
}

function PreferencesForm({preferences,onSaved,reload}: {preferences:MemberPreferences;onSaved:(data:MemberPreferences)=>void;reload:()=>void}) {
  const {request}=useAuth()
  const [theme,setTheme]=useState<Theme>(preferences.theme),[notifications,setNotifications]=useState(preferences.in_app_notifications),[digest,setDigest]=useState(preferences.email_digest)
  const [saving,setSaving]=useState(false),[error,setError]=useState(''),[conflict,setConflict]=useState(false)
  async function save(event:FormEvent) {
    event.preventDefault();setSaving(true);setError('');setConflict(false)
    try{
      const data=await request<MemberPreferences>('/organizations/'+preferences.organization_id+'/preferences/me',{method:'PATCH',body:{theme,in_app_notifications:notifications,email_digest:digest,expected_version:preferences.version}})
      if(data.organization_id!==preferences.organization_id||data.user_id!==preferences.user_id)throw new Error('Unexpected preferences response.')
      onSaved(data)
    }catch(e){setError(errorMessage(e));setConflict(e instanceof ApiError&&e.status===409)}
    finally{setSaving(false)}
  }
  return <form className="form-stack cc-settings-form" onSubmit={save}>
    <label>Appearance<select value={theme} onChange={e=>setTheme(e.target.value as Theme)} disabled={saving}><option value="dark">Dark</option><option value="light">Light</option><option value="system">Follow system</option></select></label>
    <label className="cc-check"><input type="checkbox" checked={notifications} onChange={e=>setNotifications(e.target.checked)} disabled={saving}/><span>In-app notifications<small>Save your preference for future delivery.</small></span></label>
    <label className="cc-check"><input type="checkbox" checked={digest} onChange={e=>setDigest(e.target.checked)} disabled={saving}/><span>Email digest<small>Save your preference for future email reports.</small></span></label>
    <p className="cc-info"><LockKeyhole size={16}/> Notification delivery is not connected. Preferences are stored only.</p>
    {error&&<p className="form-error" role="alert">{error}</p>}
    {conflict&&<button type="button" className="button secondary" onClick={reload}>Reload latest preferences</button>}
    <button className="button primary" disabled={saving||conflict} type="submit">{saving?'Saving…':'Save personal preferences'}</button>
  </form>
}

export default function WorkspaceSettings({organization,preferences,preferencesError,onPreferences,reloadPreferences}: {organization?:Organization;preferences:MemberPreferences|null;preferencesError:string;onPreferences:(data:MemberPreferences)=>void;reloadPreferences:()=>void}) {
  const {request}=useAuth()
  const [settings,setSettings]=useState<OrgSettings|null>(null),[error,setError]=useState(''),[revision,setRevision]=useState(0)
  const [settingsSaved,setSettingsSaved]=useState(false),[prefsSaved,setPrefsSaved]=useState(false)
  const id=organization?.id
  useEffect(()=>{
    let active=true
    setSettings(null);setError('');setSettingsSaved(false)
    if(!id)return
    void request<OrgSettings>('/organizations/'+id+'/settings').then(data=>{
      if(data.organization_id!==id)throw new Error('Unexpected organization response.')
      if(active)setSettings(data)
    }).catch(e=>{if(active)setError(errorMessage(e))})
    return ()=>{active=false}
  },[id,revision,request])
  const canManage=organization?.permissions.includes('settings:manage')??false
  return <><section className="page-heading"><div><h1>Platform settings</h1><p>{organization?.name||'Organization configuration and personal preferences'}</p></div><SlidersHorizontal className="accent" size={24}/></section>
    {!id?<section className="panel empty"><h2>No organization selected</h2><Link className="button primary" to="/identity">Manage organizations</Link></section>:<div className="cc-settings-grid">
    <section className="panel"><div className="panel-head"><div><h2>Organization settings</h2><p>Shared across workspace members</p></div><Globe className="accent" size={22}/></div>
      {!canManage&&<p className="cc-info"><LockKeyhole size={17}/> Read only. Owners and administrators can edit these settings.</p>}
      {settingsSaved&&<p className="form-success" role="status">Organization settings saved.</p>}
      {error?<><p className="form-error" role="alert">{error}</p><button className="button secondary" onClick={()=>setRevision(v=>v+1)}>Retry</button></>:settings?<SettingsForm key={settings.version} settings={settings} canManage={canManage} onSaved={data=>{setSettings(data);setSettingsSaved(true)}} reload={()=>setRevision(v=>v+1)}/>:<p className="muted-copy" role="status">Loading settings…</p>}
    </section>
    <section className="panel"><div className="panel-head"><div><h2>Personal preferences</h2><p>Only you can view or update these preferences</p></div><UserRound className="accent" size={22}/></div>
      {prefsSaved&&<p className="form-success" role="status">Personal preferences saved.</p>}
      {preferencesError?<><p className="form-error" role="alert">{preferencesError}</p><button className="button secondary" onClick={()=>{setPrefsSaved(false);reloadPreferences()}}>Retry</button></>:preferences?<PreferencesForm key={preferences.version} preferences={preferences} onSaved={data=>{onPreferences(data);setPrefsSaved(true)}} reload={()=>{setPrefsSaved(false);reloadPreferences()}}/>:<p className="muted-copy" role="status">Loading preferences…</p>}
    </section></div>}
  </>
}
