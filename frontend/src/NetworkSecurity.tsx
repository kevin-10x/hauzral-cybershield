import { useEffect,useState,type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { Activity,ArrowRight,Database,FlaskConical,KeyRound,LockKeyhole,Network,RefreshCw,Search,ShieldCheck,TriangleAlert,Copy } from 'lucide-react'
import { useAuth } from './auth'
import { errorMessage,type Organization } from './identityApi'
import { assetTimestamp,label } from './assetsApi'
import { endpointQuery,type EligibleApproval,type Page } from './endpointsApi'
import type { PurgeResult } from './eventsApi'
import { defaultNetworkFilters,directions,networkLabel,networkQuery,networkStatus,networkTypes,transports,type NetworkEvent,type NetworkFilters,type NetworkSource,type SourceCreated,type NetworkSummary } from './networkApi'

const PAGE_SIZE=15
function Paging<T>({page,change,size=PAGE_SIZE}:{page:Page<T>;change:(offset:number)=>void;size?:number}){
  return <div className="pagination"><span className="tiny">{page.items.length?'Showing '+(page.offset+1)+'–'+(page.offset+page.items.length):'No records'}</span><button className="button secondary" type="button" disabled={!page.offset} onClick={()=>change(Math.max(0,page.offset-size))}>Previous</button><button className="button secondary" type="button" disabled={!page.has_more||page.offset+size>10000} onClick={()=>change(page.offset+size)}>Next</button></div>
}

function SourceForm({base,orgId,onClose,onSaved}:{base:string;orgId:string;onClose:()=>void;onSaved:()=>void}){
  const {request}=useAuth()
  const [draft,setDraft]=useState(''),[search,setSearch]=useState(''),[offset,setOffset]=useState(0),[page,setPage]=useState<Page<EligibleApproval>|null>(null)
  const [selected,setSelected]=useState<EligibleApproval|null>(null),[confirmed,setConfirmed]=useState(false),[name,setName]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState(''),[revision,setRevision]=useState(0)
  const [created,setCreated]=useState<SourceCreated|null>(null),[copied,setCopied]=useState(false)
  useEffect(()=>{
    let active=true
    setPage(null);setSelected(null);setConfirmed(false);setError('')
    void request<Page<EligibleApproval>>(base+'/eligible?'+endpointQuery(search,10,offset)).then(data=>{if(active)setPage(data)}).catch(e=>{if(active)setError(errorMessage(e))})
    return()=>{active=false}
  },[base,search,offset,revision,request])
  async function save(e:FormEvent){
    e.preventDefault();if(!selected||!confirmed||busy)return
    setBusy(true);setError('')
    try{
      const result=await request<SourceCreated>(base+'/sources',{method:'POST',body:{name,asset_id:selected.asset_id,authorization_id:selected.authorization_id,expected_version:selected.asset_version,consent_confirmed:true}})
      if(result.organization_id!==orgId)throw new Error('Unexpected organization response.')
      setCreated(result);onSaved()
    }catch(e){setError(errorMessage(e))}finally{setBusy(false)}
  }
  if(created)return <section className="panel enrollment-secret"><div className="panel-head"><div><h2>Network source credential issued</h2><p>{created.name} · Expires {assetTimestamp(created.credential_expires_at)}</p></div><KeyRound className="accent" size={23}/></div><p className="muted-copy">This reusable lab credential is displayed only once. It is scoped to this exact source and authorization, expires in at most seven days, and cannot be recovered. Transfer privately, then revoke when testing ends.</p><div className="secret-value"><code data-testid="network-source-credential">{created.credential}</code><button className="button secondary" onClick={async()=>{try{await navigator.clipboard.writeText(created.credential);setCopied(true)}catch{setCopied(false)}}}><Copy size={16}/> {copied?'Copied':'Copy credential'}</button></div><div className="cc-info"><LockKeyhole size={17}/><span>From the project root run <code>python network_lab/fixture.py</code>. Confirm consent and paste the credential in the hidden prompt. The client sends three invented records to a loopback API; it does not inspect network traffic.</span></div><button className="button primary" onClick={()=>{setCreated(null);onClose()}}>Done</button></section>
  return <section className="panel detection-panel"><div className="panel-head"><div><h2>Register network source</h2><p>Choose a test/development asset with current passive network monitoring permission.</p></div><KeyRound className="accent" size={22}/></div>
    <form className="endpoint-search" onSubmit={e=>{e.preventDefault();setSearch(draft);setOffset(0);setRevision(v=>v+1)}}><label>Find eligible network asset<input value={draft} onChange={e=>setDraft(e.target.value)} maxLength={120} placeholder="Asset name"/></label><button className="button secondary" type="submit"><Search size={15}/> Find</button></form>
    <form className="form-stack" onSubmit={save}>
      <label>Source name<input value={name} onChange={e=>setName(e.target.value)} placeholder="E.g. Office lab fixtures" required minLength={2} maxLength={100}/></label>
      {page&&<>{page.items.length?<fieldset className="eligible-list"><legend>Choose approved lab asset</legend>{page.items.map(p=><label key={p.authorization_id} className={'eligible-option '+(p.authorization_id===selected?.authorization_id?'selected':'')}><input type="radio" name="network-approval" checked={p.authorization_id===selected?.authorization_id} onChange={()=>{setSelected(p);setConfirmed(false)}}/><div><strong>{p.asset_name}</strong><small>Revision {p.asset_version} · {p.evidence_reference}</small><small>Approval expires {assetTimestamp(p.expires_at)}</small></div><ShieldCheck size={18} className="accent"/></label>)}</fieldset>:<div className="cc-empty"><p>No eligible network approval found.</p><Link className="inline-link" to="/assets">Manage asset authorization <ArrowRight size={14}/></Link></div>}<Paging page={page} change={setOffset} size={10}/></>}
      {!page&&!error&&<p className="muted-copy" role="status">Loading eligible assets…</p>}
      <label className="asset-attest"><input type="checkbox" checked={confirmed} disabled={!selected||busy} onChange={e=>setConfirmed(e.target.checked)}/><span>I confirm the documented passive monitoring authorization and consent for synthetic fixture submissions only.</span></label>
      {error&&<p className="form-error" role="alert">{error}</p>}
      <div className="asset-form-actions"><button type="submit" className="button primary" disabled={!selected||!confirmed||busy||name.trim().length<2}>{busy?'Issuing…':'Issue source credential'}</button><button type="button" className="button secondary" disabled={busy} onClick={onClose}>Cancel</button></div>
    </form>
  </section>
}
function RevokeForm({base,source,onSaved,onClose}:{base:string;source:NetworkSource;onSaved:()=>void;onClose:()=>void}){
  const {request}=useAuth()
  const [reason,setReason]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState('')
  async function submit(e:FormEvent){e.preventDefault();if(busy)return;setBusy(true);setError('');try{await request(base+'/sources/'+source.id+'/revoke',{method:'POST',body:{expected_version:source.version,reason}});onSaved()}catch(e){setError(errorMessage(e))}finally{setBusy(false)}}
  return <form onSubmit={submit} className="form-stack revoke-form"><p className="muted-copy">Revocation permanently blocks further submissions using this credential. Existing fixture records remain until eligible retention cleanup.</p><label>Network source revocation reason<input value={reason} onChange={e=>setReason(e.target.value)} required minLength={3} maxLength={250}/></label>{error&&<p role="alert" className="form-error">{error}</p>}<div className="asset-form-actions"><button className="button danger" type="submit" disabled={busy}>Confirm source revocation</button><button className="button secondary" type="button" disabled={busy} onClick={onClose}>Cancel</button></div></form>
}
function ProtocolPanel({stats}:{stats:NetworkSummary}){
  return <section className="panel network-protocol"><div className="panel-head"><div><h2>Transport distribution</h2><p>Count of retained synthetic records, not live traffic volume.</p></div><Activity size={21} className="accent"/></div>
    {stats.stored?<div className="network-bars">{transports.map(protocol=><div key={protocol}><div className="row-between"><strong>{protocol.toUpperCase()}</strong><span>{stats[protocol].toLocaleString()} {stats[protocol]===1?'record':'records'} · {Math.round(stats[protocol]/stats.stored*100)}%</span></div><div className="network-bar-track"><div className={'network-bar network-'+protocol} style={{width:(100*stats[protocol]/stats.stored)+'%'}}/></div></div>)}</div>:<div className="cc-empty">No retained fixtures to summarize.</div>}
    <div className="form-divider"/><div className="row-between"><span className="muted-copy">Invented sample counts (sum)</span><strong>{stats.synthetic_samples.toLocaleString()}</strong></div>
  </section>
}
export default function NetworkSecurity({organization}:{organization?:Organization}){
  const {request}=useAuth(),id=organization?.id,base=id?'/organizations/'+id+'/network':''
  const allowed=organization?.permissions.includes('network:read')??false,manage=organization?.permissions.includes('network:manage')??false,retain=organization?.permissions.includes('network:retain')??false
  const [stats,setStats]=useState<NetworkSummary|null>(null),[sources,setSources]=useState<Page<NetworkSource>|null>(null),[events,setEvents]=useState<Page<NetworkEvent>|null>(null)
  const [sourceOffset,setSourceOffset]=useState(0),[eventOffset,setEventOffset]=useState(0),[sourceDraft,setSourceDraft]=useState(''),[sourceSearch,setSourceSearch]=useState('')
  const [draft,setDraft]=useState<NetworkFilters>(defaultNetworkFilters),[filters,setFilters]=useState<NetworkFilters>(defaultNetworkFilters)
  const [revision,setRevision]=useState(0),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('')
  const [issuing,setIssuing]=useState(false),[revoking,setRevoking]=useState(''),[confirm,setConfirm]=useState(false),[purging,setPurging]=useState(false),[purgeError,setPurgeError]=useState('')
  useEffect(()=>{
    let active=true;setStats(null);setSources(null);setEvents(null);setError('')
    if(!base||!allowed)return
    setBusy(true)
    void Promise.all([request<NetworkSummary>(base+'/summary'),request<Page<NetworkSource>>(base+'/sources?'+endpointQuery(sourceSearch,PAGE_SIZE,sourceOffset)),request<Page<NetworkEvent>>(base+'/events?'+networkQuery(filters,PAGE_SIZE,eventOffset))]).then(([s,ss,es])=>{
      if(s.organization_id!==id||ss.items.some(x=>x.organization_id!==id)||es.items.some(x=>x.organization_id!==id))throw new Error('Unexpected organization response.')
      if(active){setStats(s);setSources(ss);setEvents(es)}
    }).catch(e=>{if(active)setError(errorMessage(e))}).finally(()=>{if(active)setBusy(false)})
    return()=>{active=false}
  },[base,id,allowed,request,revision,sourceOffset,eventOffset,sourceSearch,filters])
  function refresh(){setRevoking('');setRevision(v=>v+1)}
  async function purge(e:FormEvent){e.preventDefault();if(!confirm||!retain||purging)return;setPurging(true);setPurgeError('');setNotice('');try{const r=await request<PurgeResult>(base+'/retention/purge',{method:'POST',body:{confirm:true}});if(r.organization_id!==id)throw new Error('Unexpected organization response.');setNotice(r.deleted+' eligible network records removed; '+r.remaining+' retained.');setConfirm(false);setEventOffset(0);refresh()}catch(e){setPurgeError(errorMessage(e))}finally{setPurging(false)}}
  function field<K extends keyof NetworkFilters>(key:K,value:NetworkFilters[K]){setDraft(v=>({...v,[key]:value}))}
  return <>
    <section className="page-heading cc-heading"><div><h1>Network security</h1><p>{organization?.name||'Organization network telemetry'} · Authorized synthetic fixtures</p></div>{allowed&&<div className="cc-controls"><button className="button secondary" disabled={busy} onClick={refresh}><RefreshCw size={16} className={busy?'spin':''}/> Refresh</button>{manage&&!issuing&&<button className="button primary" onClick={()=>{setIssuing(true);setNotice('')}}><KeyRound size={16}/> Register network source</button>}</div>}</section>
    {!id?<section className="panel empty"><Network size={30}/><h2>Choose an organization</h2><Link className="button secondary" to="/identity">Manage organizations</Link></section>:!allowed?<section className="panel restricted-note"><LockKeyhole size={24}/><div><strong>Network security restricted</strong><p>Your role cannot access network sources or telemetry.</p></div></section>:<>
      <div className="cc-info"><FlaskConical size={19}/><span>Local synthetic fixtures only. No packet capture, scanning, traffic contents or live Suricata/Zeek connection. Ready sources are authorized to submit fixtures, not online network sensors.</span></div>
      {notice&&<p className="form-success" role="status">{notice}</p>}
      <div className="endpoint-summary network-metrics">{[{title:'Ready sources',value:stats?.ready_sources,icon:Network,description:stats?stats.sources+' retained source '+(stats.sources===1?'record':'records'):'Credential and approval validity'},{title:'Retained records',value:stats?.stored,icon:Database,description:'Fixed synthetic metadata'},{title:'Last 24 hours',value:stats?.last_24h,icon:Activity,description:'Server-received records'},{title:'Warning fixtures',value:stats?.warning,icon:TriangleAlert,description:'Policy test examples only'}].map(i=><section className="metric endpoint-metric" key={i.title}><div className="metric-icon"><i.icon size={20}/></div><span className="metric-label">{i.title}</span><strong className="cc-number">{i.value??'—'}</strong><small>{i.description}</small></section>)}</div>
      {error&&<p className="form-error" role="alert">{error}</p>}
      {busy&&<p className="cc-empty" role="status">Loading network records…</p>}
      {issuing&&<SourceForm base={base} orgId={id} onClose={()=>setIssuing(false)} onSaved={()=>{setSourceOffset(0);refresh()}}/>}
      {stats&&<div className="network-overview-grid"><ProtocolPanel stats={stats}/><section className="panel network-retention"><div className="panel-head"><div><h2>Storage &amp; retention</h2><p>{stats.stored.toLocaleString()} / {stats.storage_limit.toLocaleString()} retained records</p></div><Database size={21} className="accent"/></div><progress value={stats.stored} max={stats.storage_limit} aria-label="Network event storage usage"/><p className="muted-copy">{stats.purge_eligible} eligible for permanent cleanup. A record must be at least 30 days old and its source credential expired. Source history is retained.</p>{retain&&<form className="form-stack" onSubmit={purge}><label className="asset-attest"><input type="checkbox" checked={confirm} onChange={e=>setConfirm(e.target.checked)} disabled={!stats.purge_eligible||purging}/><span>Confirm permanent removal of eligible network records.</span></label>{purgeError&&<p className="form-error" role="alert">{purgeError}</p>}<button type="submit" className="button secondary" disabled={!stats.purge_eligible||!confirm||purging}>Purge eligible network records</button></form>}</section></div>}
      <section className="panel detection-panel"><div className="panel-head"><div><h2>Network sources</h2><p>{stats?stats.sources+' / '+stats.source_limit+' historical sources · ':''}Credentials are never shown in the list.</p></div><Network size={20} className="accent"/></div>
        <form className="endpoint-search" onSubmit={e=>{e.preventDefault();setSourceSearch(sourceDraft.trim());setSourceOffset(0);setRevision(v=>v+1)}}><label>Search network sources<input value={sourceDraft} onChange={e=>setSourceDraft(e.target.value)} maxLength={120} placeholder="Source or asset name"/></label><button type="submit" className="button secondary"><Search size={15}/> Search</button></form>
        {sources&&<>{sources.items.length?<ul className="endpoint-records">{sources.items.map(source=><li key={source.id}><div className="endpoint-record-main network-source-row"><div className="endpoint-record-name"><div className="metric-icon"><Network size={18}/></div><div><strong>{source.name}</strong><small>{source.asset_name} · Revision {source.asset_version}</small></div></div><div className="endpoint-record-field"><span>Issued</span><strong>{assetTimestamp(source.issued_at)}</strong></div><div className="endpoint-record-field"><span>Credential expires</span><strong>{assetTimestamp(source.credential_expires_at)}</strong></div><span className={'asset-status endpoint-'+(source.status==='ready'?'pending':source.status)}><span className="dot"/>{networkStatus(source.status)}</span></div>
          <details className="endpoint-record-details"><summary>Source provenance</summary><dl className="asset-facts"><div><dt>Source ID</dt><dd className="asset-id">{source.id}</dd></div><div><dt>Asset ID</dt><dd className="asset-id">{source.asset_id}</dd></div><div><dt>Approval ID</dt><dd className="asset-id">{source.authorization_id}</dd></div>{source.revocation_reason&&<div><dt>Revocation reason</dt><dd>{source.revocation_reason}</dd></div>}</dl></details>
          <div className="detection-actions"><button type="button" className="button secondary" onClick={()=>{const f={...defaultNetworkFilters,source_id:source.id};setDraft(f);setFilters(f);setEventOffset(0)}}>View source records <ArrowRight size={14}/></button>{manage&&source.status!=='revoked'&&revoking!==source.id&&<button className="button secondary" onClick={()=>setRevoking(source.id)}>Revoke source</button>}</div>
          {manage&&revoking===source.id&&<RevokeForm base={base} source={source} onSaved={()=>{setNotice('Network source revoked.');refresh()}} onClose={()=>setRevoking('')}/>}
        </li>)}</ul>:<div className="asset-empty"><Network className="accent" size={28}/><h3>No network sources found</h3><p className="muted-copy">Register a source for a documented lab approval.</p></div>}<Paging page={sources} change={setSourceOffset}/></>}
      </section>
      <section className="panel detection-panel"><div className="panel-head"><div><h2>Network event explorer</h2><p>Review normalized metadata and source provenance.</p></div><Activity className="accent" size={20}/></div>
        <form className="event-filters network-filters" onSubmit={e=>{e.preventDefault();setEventOffset(0);setFilters({...draft})}}>
          <label>Source or asset<input aria-label="Network event search" value={draft.search} onChange={e=>field('search',e.target.value)} maxLength={120} placeholder="Search names"/></label>
          <label>Event type<select aria-label="Network event type" value={draft.event_type} onChange={e=>field('event_type',e.target.value as NetworkFilters['event_type'])}><option value="">All types</option>{networkTypes.map(v=><option key={v} value={v}>{networkLabel(v)}</option>)}</select></label>
          <label>Transport<select aria-label="Network transport" value={draft.transport} onChange={e=>field('transport',e.target.value as NetworkFilters['transport'])}><option value="">All transports</option>{transports.map(v=><option key={v} value={v}>{v.toUpperCase()}</option>)}</select></label>
          <label>Direction<select aria-label="Network direction" value={draft.direction} onChange={e=>field('direction',e.target.value as NetworkFilters['direction'])}><option value="">All directions</option>{directions.map(v=><option key={v} value={v}>{label(v)}</option>)}</select></label>
          <label>Severity<select aria-label="Network severity" value={draft.severity} onChange={e=>field('severity',e.target.value as NetworkFilters['severity'])}><option value="">All severities</option><option value="info">Info</option><option value="warning">Warning</option></select></label>
          <label>Received<select aria-label="Network received window" value={draft.hours} onChange={e=>field('hours',e.target.value as NetworkFilters['hours'])}><option value="">All retained</option><option value="24">Last 24 hours</option><option value="168">Last 7 days</option><option value="720">Last 30 days</option></select></label>
          <button className="button primary" type="submit"><Search size={15}/> Apply</button><button className="button secondary" type="button" onClick={()=>{setDraft(defaultNetworkFilters);setFilters(defaultNetworkFilters);setEventOffset(0)}}>Reset</button>
        </form>
        {filters.source_id&&<div className="cc-info"><span>Filtered to source <strong>{filters.source_id}</strong>. Reset to show all sources.</span></div>}
        {events&&<>{events.items.length?<ul className="security-event-list">{events.items.map(event=><li key={event.id}><div className="security-event-row network-event-row"><div className="event-icon"><Activity size={16}/></div><div className="event-description"><strong>{networkLabel(event.event_type)}</strong><small>{event.source_name} · {event.asset_name} · {event.transport.toUpperCase()} / {label(event.direction)} · {event.sample_count} synthetic {event.sample_count===1?'sample':'samples'}</small></div><span className={'pill '+(event.severity==='warning'?'event-warning':'')}>{label(event.severity)}</span><time dateTime={event.received_at}>{assetTimestamp(event.received_at)}</time></div><details className="endpoint-record-details"><summary>Fixture provenance</summary><dl className="asset-facts"><div><dt>Event ID</dt><dd className="asset-id">{event.id}</dd></div><div><dt>Client event ID</dt><dd className="asset-id">{event.client_event_id}</dd></div><div><dt>Source ID</dt><dd className="asset-id">{event.source_id}</dd></div><div><dt>Classification</dt><dd>Invented lab fixture</dd></div></dl></details></li>)}</ul>:<div className="cc-empty">No network events match these filters.</div>}<Paging page={events} change={setEventOffset}/></>}
      </section>
    </>}
  </>
}
