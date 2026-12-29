import { useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { Activity, ArrowRight, Database, FlaskConical, Info, LockKeyhole, RefreshCw, Search, Trash2, TriangleAlert } from 'lucide-react'
import { useAuth } from './auth'
import { errorMessage, type Organization } from './identityApi'
import { assetTimestamp } from './assetsApi'
import { defaultEventFilters, eventLabel, eventQuery, eventTypes, type EventFilters, type EventPage, type EventSummary, type PurgeResult } from './eventsApi'

const PAGE_SIZE = 25

export default function SecurityEvents({organization}:{organization?:Organization}) {
  const {request}=useAuth()
  const id=organization?.id
  const base=id?'/organizations/'+id+'/events':''
  const allowed=organization?.permissions.includes('events:read')??false
  const canPurge=organization?.permissions.includes('events:retain')??false
  const [summary,setSummary]=useState<EventSummary|null>(null)
  const [page,setPage]=useState<EventPage|null>(null)
  const [draft,setDraft]=useState<EventFilters>(defaultEventFilters)
  const [filters,setFilters]=useState<EventFilters>(defaultEventFilters)
  const [offset,setOffset]=useState(0)
  const [revision,setRevision]=useState(0)
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [purging,setPurging]=useState(false)
  const [confirm,setConfirm]=useState(false)
  const [purgeError,setPurgeError]=useState('')
  const [receipt,setReceipt]=useState('')
  useEffect(()=>{
    let active=true
    setSummary(null);setPage(null);setError('')
    if(!base||!allowed){setBusy(false);return}
    setBusy(true)
    void Promise.all([
      request<EventSummary>(base+'/summary'),
      request<EventPage>(base+'?'+eventQuery(filters,PAGE_SIZE,offset))
    ]).then(([stats,rows])=>{
      if(stats.organization_id!==id||rows.items.some(item=>item.organization_id!==id))throw new Error('Unexpected organization response.')
      if(active){setSummary(stats);setPage(rows)}
    }).catch(e=>{if(active)setError(errorMessage(e))}).finally(()=>{if(active)setBusy(false)})
    return()=>{active=false}
  },[base,id,allowed,request,filters,offset,revision])
  async function purge(e:FormEvent){
    e.preventDefault()
    if(!canPurge||!confirm)return
    setPurging(true);setPurgeError('');setReceipt('')
    try {
      const result=await request<PurgeResult>(base+'/retention/purge',{method:'POST',body:{confirm:true}})
      if(result.organization_id!==id)throw new Error('Unexpected organization response.')
      setReceipt(result.deleted+' eligible event'+(result.deleted===1?'':'s')+' removed. '+result.remaining+' retained.')
      setConfirm(false);setOffset(0);setRevision(v=>v+1)
    }catch(e){setPurgeError(errorMessage(e))}finally{setPurging(false)}
  }
  function apply(e:FormEvent){e.preventDefault();setOffset(0);setFilters({...draft})}
  return <>
    <section className="page-heading"><div><h1>Security events</h1><p>{organization?organization.name+' · Authenticated synthetic lab events':'Organization security events'}</p></div>
      {allowed&&<button className="button secondary" disabled={busy||purging} onClick={()=>setRevision(v=>v+1)}><RefreshCw size={16} className={busy?'spin':''}/> Refresh</button>}
    </section>
    {!id?<section className="panel empty"><div className="empty-icon"><Activity size={30}/></div><h2>Choose an organization</h2><Link className="button primary" to="/identity">Manage organizations <ArrowRight size={15}/></Link></section>:
      !allowed?<section className="panel restricted-note"><LockKeyhole size={24}/><div><strong>Security events restricted</strong><p>Your role cannot read event records.</p></div></section>:<>
        <div className="cc-info"><FlaskConical size={19}/><span>Only explicit synthetic test events are accepted. These are not detected threats or live device logs.</span></div>
        {error&&<section className="panel cc-empty"><p role="alert" className="form-error">{error}</p><button className="button secondary" onClick={()=>setRevision(v=>v+1)}>Retry</button></section>}
        {busy&&<p className="cc-empty" role="status">Loading security events…</p>}
        {summary&&<>
          <div className="section-head"><h2>Event overview</h2><span className="tiny">Measured {assetTimestamp(summary.generated_at)}</span></div>
          <div className="metrics cc-metrics">
            <section className="metric"><div className="metric-icon"><Database size={20}/></div><span className="metric-label">Stored events</span><strong className="cc-number">{summary.stored.toLocaleString()}</strong><small>Of {summary.storage_limit.toLocaleString()} capacity</small></section>
            <section className="metric"><div className="metric-icon"><Activity size={20}/></div><span className="metric-label">Last 24 hours</span><strong className="cc-number">{summary.last_24h.toLocaleString()}</strong><small>Accepted events</small></section>
            <section className="metric"><div className="metric-icon"><Info size={20}/></div><span className="metric-label">Informational</span><strong className="cc-number">{summary.info.toLocaleString()}</strong><small>Passed synthetic tests</small></section>
            <section className="metric"><div className="metric-icon"><TriangleAlert size={20}/></div><span className="metric-label">Warnings</span><strong className="cc-number warn-text">{summary.warning.toLocaleString()}</strong><small>Failed synthetic tests</small></section>
          </div>
          <section className="panel event-retention">
            <div className="panel-head"><div><h2>Storage &amp; retention</h2><p>{summary.purge_eligible.toLocaleString()} eligible for cleanup · {summary.retention_days}-day minimum retention window</p></div><Database size={21} className="accent"/></div>
            <progress aria-label="Event storage usage" max={summary.storage_limit} value={summary.stored}/>
            <p className="muted-copy">Cleanup is manual and permanently removes only events at least 30 days old whose originating credentials have expired. No automatic deletion.</p>
            {canPurge&&<form className="retention-form" onSubmit={purge}>
              <label className="asset-attest"><input type="checkbox" checked={confirm} onChange={e=>setConfirm(e.target.checked)} disabled={purging}/><span>I confirm permanent removal of eligible events only.</span></label>
              <button type="submit" className="button danger" disabled={!confirm||purging||busy||summary.purge_eligible===0}><Trash2 size={16}/> {purging?'Cleaning up…':'Purge eligible events'}</button>
            </form>}
            {receipt&&<p role="status" className="success">{receipt}</p>}
            {purgeError&&<p className="form-error" role="alert">{purgeError}</p>}
          </section>
        </>}
        <section className="panel event-explorer">
          <div className="panel-head"><div><h2>Event explorer</h2><p>Filter recorded events by asset, test type, severity or receipt time.</p></div><Activity size={22} className="accent"/></div>
          <form className="event-filters" onSubmit={apply}>
            <label className="event-search">Asset name<input aria-label="Asset name" value={draft.search} onChange={e=>setDraft({...draft,search:e.target.value})} maxLength={120} placeholder="Search asset name"/></label>
            <label>Event type<select aria-label="Event type" value={draft.event_type} onChange={e=>setDraft({...draft,event_type:e.target.value as EventFilters['event_type']})}><option value="">All types</option>{eventTypes.map(type=><option key={type} value={type}>{eventLabel(type)}</option>)}</select></label>
            <label>Severity<select aria-label="Severity" value={draft.severity} onChange={e=>setDraft({...draft,severity:e.target.value as EventFilters['severity']})}><option value="">All severities</option><option value="info">Informational</option><option value="warning">Warning</option></select></label>
            <label>Received<select aria-label="Received" value={draft.hours} onChange={e=>setDraft({...draft,hours:e.target.value as EventFilters['hours']})}><option value="">All retained</option><option value="24">Last 24 hours</option><option value="168">Last 7 days</option><option value="720">Last 30 days</option></select></label>
            <button type="submit" className="button primary"><Search size={15}/> Apply</button>
            <button type="button" className="button secondary" onClick={()=>{setDraft(defaultEventFilters);setFilters({...defaultEventFilters});setOffset(0)}}>Reset</button>
          </form>
          {page&&<>{page.items.length===0?<div className="cc-empty"><p>No recorded events match these filters.</p><p>Enroll an authorized lab agent, then run it with <code>--once --synthetic-events</code>.</p><Link className="inline-link" to="/endpoints">Manage endpoint agents <ArrowRight size={14}/></Link></div>:
          <ul className="security-event-list">{page.items.map(event=><li key={event.id}>
            <div className="security-event-row"><span className={'event-icon '+(event.severity==='warning'?'event-warning':'')}>{event.severity==='warning'?<TriangleAlert size={17}/>:<Info size={17}/>}</span>
              <div className="event-description"><strong>{eventLabel(event.event_type)}</strong><small>{event.asset_name}</small></div>
              <span className={'pill '+(event.severity==='warning'?'event-warning':'')}>{event.severity==='warning'?'Warning':'Informational'}</span>
              <time dateTime={event.received_at}>{assetTimestamp(event.received_at)}</time>
            </div>
            <details className="endpoint-record-details"><summary>Event provenance</summary><dl className="asset-facts"><div><dt>Record ID</dt><dd>{event.id}</dd></div><div><dt>Asset ID</dt><dd>{event.asset_id}</dd></div><div><dt>Agent ID</dt><dd>{event.agent_id}</dd></div><div><dt>Client event ID</dt><dd>{event.client_event_id}</dd></div><div><dt>Source</dt><dd>Synthetic lab event</dd></div></dl></details>
          </li>)}</ul>}
          <div className="pagination"><span className="tiny">{page.items.length?('Showing '+(page.offset+1)+'–'+(page.offset+page.items.length)):'No results'}</span><button type="button" className="button secondary" disabled={page.offset===0} onClick={()=>setOffset(Math.max(0,page.offset-PAGE_SIZE))}>Previous</button><button type="button" className="button secondary" disabled={!page.has_more} onClick={()=>setOffset(page.offset+PAGE_SIZE)}>Next</button></div></>}
        </section>
      </>}
  </>
}
