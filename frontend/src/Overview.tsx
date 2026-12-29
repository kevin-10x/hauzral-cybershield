import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Activity, ArrowRight, Database, Fingerprint, LockKeyhole, Monitor, Network, RefreshCw, Radar,ScanLine, Server, Shield, Siren, Users, UserPlus } from 'lucide-react'
import { databaseLabel, type SystemStatus } from './api'
import { useAuth } from './auth'
import { errorMessage, type Organization } from './identityApi'
import { actionLabel, formatDay, formatTimestamp, telemetryValue, windowQuery, windowSelection, type DashboardSummary, type ActivityEvent, type IdentityActivity, type WindowSelection } from './workspaceApi'

export function WindowPicker({value,onChange}: {value:WindowSelection;onChange:(value:WindowSelection)=>void}) {
  return <label className="window-picker"><span>Time range</span><select aria-label="Time range" value={value} onChange={e=>onChange(windowSelection(e.target.value))}><option value="default">Organization default</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option></select></label>
}

export function EventList({events,timezone}: {events:ActivityEvent[];timezone:string}) {
  if (!events.length) return <p className="muted-copy cc-empty">No organization audit events in this time range.</p>
  return <ul className="event-list">{events.map(event=><li key={event.id}><span className="event-icon"><Activity size={16}/></span><div><strong>{actionLabel(event.action)}</strong><small>{event.actor_name || 'Former member or system'}</small></div><time dateTime={event.occurred_at}>{formatTimestamp(event.occurred_at,timezone)}</time></li>)}</ul>
}

function ActivityChart({activity}: {activity:IdentityActivity}) {
  const maximum=Math.max(1,...activity.series.map(point=>point.count))
  const tickStep=Math.max(1,Math.ceil(maximum/4)), chartMax=Math.ceil(maximum/tickStep)*tickStep
  const ticks=Array.from({length:chartMax/tickStep+1},(_,i)=>i*tickStep)
  const width=640, height=148, left=39, plot=width-left-15, step=plot/activity.series.length
  const indexes=new Set([0,Math.round((activity.series.length-1)/3),Math.round((activity.series.length-1)*2/3),activity.series.length-1])
  return <><div className="chart-header"><strong>{activity.event_count.toLocaleString()}</strong><span>audit events in range</span></div>
    <svg className="cc-chart" viewBox="0 0 640 188" role="img" aria-label={activity.event_count+' organization audit events by calendar day'}>
      {ticks.map(n=><g key={n}><line x1={left} y1={height-n/chartMax*128} x2={width-15} y2={height-n/chartMax*128} className="chart-grid"/><text x={left-7} y={height-n/chartMax*128+4} textAnchor="end">{n}</text></g>)}
      {activity.series.map((point,i)=><g key={point.day}>{point.count>0&&<rect x={left+i*step+step*.17} y={height-point.count/chartMax*128} width={step*.66} height={point.count/chartMax*128} rx={Math.min(3,step*.18)} className="chart-bar"><title>{formatDay(point.day)}: {point.count} events</title></rect>}{indexes.has(i)&&<text x={left+(i+.5)*step} y={height+23} textAnchor={i===0?'start':i===activity.series.length-1?'end':'middle'}>{formatDay(point.day)}</text>}</g>)}
    </svg>
    <details className="chart-details"><summary>Daily counts</summary><div className="table-scroll"><table className="identity-table"><thead><tr><th>Date</th><th>Events</th></tr></thead><tbody>{activity.series.map(p=><tr key={p.day}><td>{p.day}</td><td>{p.count}</td></tr>)}</tbody></table></div></details></>
}

const telemetryItems = [
  {key:'assets',label:'Registered assets',icon:Monitor,href:'/assets'},
  {key:'endpoints',label:'Online endpoints',icon:Activity,href:'/endpoints'},
  {key:'events',label:'Synthetic events',icon:Activity,href:'/events'},
  {key:'threats',label:'Unresolved lab alerts',icon:Shield,href:'/threats'},
  {key:'network',label:'Network fixture records',icon:Network,href:'/network'},
  {key:'incidents',label:'Open incidents',icon:Siren,href:'/incidents'},
  {key:'vulnerabilities',label:'Unclosed lab findings',icon:ScanLine,href:'/vulnerabilities'},
  {key:'intelligence',label:'Synthetic intelligence matches',icon:Radar,href:'/threat-intelligence'}
] as const

function PlatformHealth({system}: {system:SystemStatus|null}) {
  return <section className="panel platform-health"><div><h2>Platform health</h2><p>Service status · not organization telemetry</p></div><div className="health-item"><Server size={20}/><div><small>API service</small><strong>{system ? system.api==='online'?'Online':'Offline':'Checking'}</strong></div><span className={'dot '+(system?.api==='online'?'good':system?'bad':'muted')}/></div><div className="health-item"><Database size={20}/><div><small>PostgreSQL</small><strong>{system?databaseLabel(system.database):'Checking'}</strong></div><span className={'dot '+(system?.database==='connected'?'good':system?'warn':'muted')}/></div></section>
}

export default function Overview({organization,organizationLoading,organizationError,system,loading,refresh}: {organization?:Organization;organizationLoading:boolean;organizationError:string;system:SystemStatus|null;loading:boolean;refresh:()=>void}) {
  const {request}=useAuth()
  const [range,setRange]=useState<WindowSelection>('default')
  const [revision,setRevision]=useState(0)
  const [summary,setSummary]=useState<DashboardSummary|null>(null)
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const id=organization?.id
  useEffect(()=>{
    let active=true
    setSummary(null);setError('')
    if (!id) {setBusy(false);return}
    setBusy(true)
    const query=windowQuery(range)
    void request<DashboardSummary>('/organizations/'+id+'/dashboard/summary'+(query?'?'+query:'')).then(data=>{
      if(data.organization_id!==id) throw new Error('Unexpected organization response.')
      if(active)setSummary(data)
    }).catch(e=>{if(active)setError(errorMessage(e))}).finally(()=>{if(active)setBusy(false)})
    return ()=>{active=false}
  },[id,range,revision,request])
  const posture=summary?.posture
  const activity=summary?.activity
  return <>
    <section className="page-heading cc-heading"><div><h1>Security overview</h1><p>{organization ? organization.name+' · Organization security posture' : 'Your organization security workspace'}</p></div>
      <div className="cc-controls">{id&&<WindowPicker value={range} onChange={setRange}/>}<button className="button secondary" disabled={busy||loading} onClick={()=>{setRevision(v=>v+1);refresh()}}><RefreshCw size={16} className={busy||loading?'spin':''}/> Refresh</button></div>
    </section>
    {organizationError&&<p className="form-error" role="alert">{organizationError}</p>}
    {!id&&<section className="panel empty"><div className="empty-icon"><Users size={30}/></div><h2>{organizationLoading?'Loading organizations…':'Create or join an organization'}</h2><p>Organization metrics appear once you have a workspace.</p><Link className="button primary" to="/identity">Manage identity & access <ArrowRight size={16}/></Link></section>}
    {id&&busy&&<section className="panel cc-empty" role="status">Loading organization metrics…</section>}
    {error&&<div className="panel cc-empty"><p className="form-error" role="alert">{error}</p><button className="button secondary" onClick={()=>setRevision(v=>v+1)}>Retry dashboard</button></div>}
    {summary&&<>
      <div className="section-head"><h2>Identity posture</h2><span className="tiny">Measured {formatTimestamp(summary.generated_at,summary.timezone)}</span></div>
      {posture?<div className="metrics cc-metrics">
        <section className="metric"><div className="metric-icon"><Users size={20}/></div><span className="metric-label">Organization members</span><strong className="cc-number">{posture.total_members}</strong><small>{posture.active_members} active accounts</small></section>
        <section className="metric"><div className="metric-icon"><Fingerprint size={20}/></div><span className="metric-label">MFA coverage</span><strong className="cc-number">{posture.mfa_coverage_percent===null?'—':posture.mfa_coverage_percent+'%'}</strong>{posture.mfa_coverage_percent!==null&&<progress aria-label="MFA coverage" max="100" value={posture.mfa_coverage_percent}/>}<small>{posture.mfa_enabled_members} of {posture.active_members} active members</small></section>
        <section className="metric"><div className="metric-icon"><LockKeyhole size={20}/></div><span className="metric-label">Privileged without MFA</span><strong className={'cc-number '+(posture.privileged_without_mfa?'warn-text':'')}>{posture.privileged_without_mfa}</strong><small>{posture.privileged_members} active owners and admins</small></section>
        <section className="metric"><div className="metric-icon"><UserPlus size={20}/></div><span className="metric-label">Pending invitations</span><strong className="cc-number">{posture.pending_invitations}</strong><small>Valid, unaccepted invitations</small></section>
      </div>:<section className="panel restricted-note"><LockKeyhole size={20}/><div><strong>Identity posture restricted</strong><p>Your role does not have permission to view these metrics.</p></div></section>}
      <div className="section-head telemetry-heading"><h2>Inventory &amp; security telemetry</h2><span className="tiny">Local heartbeats, synthetic events, alerts, network, vulnerability and intelligence fixtures</span></div>
      <div className="metrics cc-metrics telemetry-metrics">{telemetryItems.map(item=><Link to={item.href} className="metric telemetry-card" key={item.key}><div className="row-between"><div className="metric-icon"><item.icon size={20}/></div><ArrowRight size={15}/></div><span className="metric-label">{item.label}</span><strong className={'cc-number '+(summary.telemetry[item.key].count===null?'muted-number':'')}>{telemetryValue(summary.telemetry[item.key])}</strong><small><span className={'dot '+(['inventory_only','heartbeat_only','synthetic_only','synthetic_alerts'].includes(summary.telemetry[item.key].status)?'good':'muted')}/> {summary.telemetry[item.key].status==='inventory_only'?'Inventory only':summary.telemetry[item.key].status==='heartbeat_only'?'Heartbeat only':['synthetic_only','synthetic_alerts'].includes(summary.telemetry[item.key].status)?'Synthetic lab only':summary.telemetry[item.key].status==='restricted'?'Access restricted':'Not connected'}</small></Link>)}</div>
      {activity?<div className="cc-activity-grid">
        <section className="panel"><div className="panel-head"><div><h2>Identity activity</h2><p>{summary.window_days} calendar days · {summary.timezone}</p></div><span className="activity-badge"><span className="dot good"/> Audit events</span></div><ActivityChart activity={activity}/></section>
        <section className="panel"><div className="panel-head"><div><h2>Recent activity</h2><p>Recorded organization changes</p></div><Link className="inline-link" to="/audit">View all <ArrowRight size={14}/></Link></div><EventList events={activity.recent} timezone={summary.timezone}/></section>
      </div>:<section className="panel restricted-note"><LockKeyhole size={20}/><div><strong>Audit activity restricted</strong><p>Your role does not have permission to view organization audit events.</p></div></section>}
    </>}
    <PlatformHealth system={system}/>
    <section className="panel risk-note"><Shield size={20} className="accent"/><div><strong>Development environment</strong><p>Identity data is measured from the workspace. Asset counts are declared inventory; online endpoints reflect recent heartbeats. Synthetic events, alerts and vulnerability findings are demonstrations, not real threat findings.</p></div></section>
  </>
}
