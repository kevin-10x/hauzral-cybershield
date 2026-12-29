import { useEffect, useState, type FormEvent } from 'react'
import { Activity, ArrowRight, ClipboardCheck, Copy, KeyRound, LockKeyhole, Monitor, RefreshCw, Search, ShieldCheck, Wifi, WifiOff } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useAuth } from './auth'
import { errorMessage, type Organization } from './identityApi'
import { assetTimestamp, label } from './assetsApi'
import { endpointQuery, statusLabel, type EligibleApproval, type Endpoint, type EndpointSummary, type Enrollment, type EnrollmentCreated, type Page } from './endpointsApi'

const PAGE_SIZE=15
function ConnectionStatus({status}:{status:Endpoint['status']|Enrollment['status']}) {
  return <span className={'asset-status endpoint-status endpoint-'+status}><span className="dot"/> {statusLabel(status)}</span>
}
function Paging({page,onChange,size=PAGE_SIZE}:{page:Page<unknown>;onChange:(offset:number)=>void;size?:number}) {
  return <div className="pagination"><span className="tiny">{page.items.length?String(page.offset+1)+'–'+String(page.offset+page.items.length):'No records on this page'}</span><button type="button" className="button secondary" disabled={page.offset===0} onClick={()=>onChange(Math.max(0,page.offset-size))}>Previous</button><button type="button" className="button secondary" disabled={!page.has_more||page.offset+size>10000} onClick={()=>onChange(page.offset+size)}>Next</button></div>
}
function IssueForm({base,onClose,onIssued}:{base:string;onClose:()=>void;onIssued:()=>void}) {
  const {request}=useAuth()
  const [draft,setDraft]=useState(''),[search,setSearch]=useState(''),[offset,setOffset]=useState(0),[page,setPage]=useState<Page<EligibleApproval>|null>(null)
  const [selected,setSelected]=useState<EligibleApproval|null>(null),[confirmed,setConfirmed]=useState(false),[error,setError]=useState(''),[loading,setLoading]=useState(false),[saving,setSaving]=useState(false),[revision,setRevision]=useState(0)
  const [created,setCreated]=useState<EnrollmentCreated|null>(null),[copied,setCopied]=useState(false)
  useEffect(()=>{
    let active=true
    setPage(null);setSelected(null);setConfirmed(false);setError('');setLoading(true)
    void request<Page<EligibleApproval>>(base+'/eligible?'+endpointQuery(search,10,offset)).then(data=>{if(active)setPage(data)}).catch(e=>{if(active)setError(errorMessage(e))}).finally(()=>{if(active)setLoading(false)})
    return()=>{active=false}
  },[base,search,offset,revision,request])
  async function issue(event:FormEvent) {
    event.preventDefault();if(!selected||!confirmed)return
    setSaving(true);setError('')
    try{
      const data=await request<EnrollmentCreated>(base+'/enrollments',{method:'POST',body:{asset_id:selected.asset_id,authorization_id:selected.authorization_id,expected_version:selected.asset_version,consent_confirmed:confirmed}})
      setCreated(data);onIssued()
    }catch(e){setError(errorMessage(e))}finally{setSaving(false)}
  }
  if(created)return <section className="panel enrollment-secret"><div className="panel-head"><div><h2>Enrollment token issued</h2><p>{created.asset_name} · Expires {assetTimestamp(created.expires_at)}</p></div><KeyRound className="accent" size={25}/></div>
    <p className="muted-copy">Copy this token now. It is shown once, expires within ten minutes, and can be exchanged only once. Transfer it privately to the consenting lab user.</p>
    <div className="secret-value"><code data-testid="endpoint-enrollment-token">{created.enrollment_token}</code><button className="button secondary" onClick={async()=>{try{await navigator.clipboard.writeText(created.enrollment_token);setCopied(true)}catch{setCopied(false)}}}><Copy size={15}/> {copied?'Copied':'Copy token'}</button></div>
    <div className="cc-info"><LockKeyhole size={17}/><span>Run the local foreground client from the project root: <code>python agent/agent.py --once</code>. Type YES and paste the token into the hidden prompt. Do not put credentials in command arguments.</span></div>
    <button className="button primary" onClick={()=>{setCreated(null);onClose()}}>Done</button>
  </section>
  return <section className="panel endpoint-issue"><div className="panel-head"><div><h2>Issue enrollment token</h2><p>Only registered assets with a current endpoint telemetry authorization qualify.</p></div><KeyRound className="accent" size={22}/></div>
    <form className="endpoint-search" onSubmit={e=>{e.preventDefault();setSearch(draft);setOffset(0)}}><label>Find eligible asset<input aria-label="Find eligible asset" value={draft} onChange={e=>setDraft(e.target.value)} placeholder="Asset name" maxLength={120}/></label><button type="submit" className="button secondary"><Search size={15}/> Find</button><button type="button" className="button secondary" onClick={()=>setRevision(v=>v+1)}>Refresh</button></form>
    {loading&&<p role="status" className="cc-empty muted-copy">Loading eligible assets…</p>}
    <form className="form-stack" onSubmit={issue}>
      {page&&<>{page.items.length?<fieldset className="eligible-list"><legend>Choose asset and authorization</legend>{page.items.map(record=><label key={record.authorization_id} className={'eligible-option '+(selected?.authorization_id===record.authorization_id?'selected':'')}><input type="radio" name="approval" checked={selected?.authorization_id===record.authorization_id} onChange={()=>{setSelected(record);setConfirmed(false)}}/><div><strong>{record.asset_name}</strong><small>Revision {record.asset_version} · {record.evidence_reference}</small><small>Approval expires {assetTimestamp(record.expires_at)}</small></div><ShieldCheck size={18} className="accent"/></label>)}</fieldset>:<div className="cc-empty"><p>No eligible authorization found.</p><Link className="inline-link" to="/assets">Manage asset authorization <ArrowRight size={14}/></Link></div>}<Paging page={page} onChange={setOffset} size={10}/></>}
      <label className="asset-attest"><input type="checkbox" checked={confirmed} disabled={!selected||saving} onChange={e=>setConfirmed(e.target.checked)}/><span>I confirm the required documented permission and local user's explicit consent for this lab asset.</span></label>
      {error&&<p role="alert" className="form-error">{error}</p>}
      <div className="asset-form-actions"><button className="button primary" disabled={!selected||!confirmed||saving} type="submit">{saving?'Issuing…':'Generate one-time token'}</button><button className="button secondary" type="button" disabled={saving} onClick={onClose}>Cancel</button></div>
    </form>
  </section>
}
function RevokeForm({path,version,kind,onSaved,onClose}:{path:string;version:number;kind:'agent'|'enrollment';onSaved:()=>void;onClose:()=>void}) {
  const {request}=useAuth()
  const [reason,setReason]=useState(''),[saving,setSaving]=useState(false),[error,setError]=useState('')
  async function submit(e:FormEvent){
    e.preventDefault();setSaving(true);setError('')
    try{await request(path,{method:'POST',body:{reason,expected_version:version}});onSaved()}catch(e){setError(errorMessage(e))}finally{setSaving(false)}
  }
  return <form className="form-stack revoke-form" onSubmit={submit}><p className="muted-copy">{kind==='agent'?'Revocation permanently denies further heartbeats for this credential.':'Revocation permanently denies enrollment with this token.'}</p><label>Revocation reason<input required minLength={3} maxLength={250} value={reason} onChange={e=>setReason(e.target.value)}/></label>{error&&<p className="form-error" role="alert">{error}</p>}<div className="asset-form-actions"><button className="button danger" type="submit" disabled={saving}>Confirm revocation</button><button className="button secondary" type="button" onClick={onClose} disabled={saving}>Cancel</button></div></form>
}

export default function Endpoints({organization}:{organization?:Organization}) {
  const {request}=useAuth()
  const allowed=organization?.permissions.includes('endpoints:read')??false
  const manage=organization?.permissions.includes('endpoints:manage')??false
  const base=organization?'/organizations/'+organization.id+'/endpoints':''
  const [stats,setStats]=useState<EndpointSummary|null>(null),[agents,setAgents]=useState<Page<Endpoint>|null>(null),[enrollments,setEnrollments]=useState<Page<Enrollment>|null>(null)
  const [agentOffset,setAgentOffset]=useState(0),[tokenOffset,setTokenOffset]=useState(0),[revision,setRevision]=useState(0),[draft,setDraft]=useState(''),[search,setSearch]=useState('')
  const [error,setError]=useState(''),[busy,setBusy]=useState(false),[issuing,setIssuing]=useState(false),[revoking,setRevoking]=useState(''),[notice,setNotice]=useState('')
  const id=organization?.id
  useEffect(()=>{
    let active=true
    setStats(null);setAgents(null);setEnrollments(null);setError('')
    if(!base||!allowed)return
    setBusy(true)
    void Promise.all([request<EndpointSummary>(base+'/summary'),request<Page<Endpoint>>(base+'?'+endpointQuery(search,PAGE_SIZE,agentOffset)),request<Page<Enrollment>>(base+'/enrollments?'+endpointQuery('',PAGE_SIZE,tokenOffset))]).then(([summary,devices,tokens])=>{
      if(summary.organization_id!==id||devices.items.some(v=>v.organization_id!==id)||tokens.items.some(v=>v.organization_id!==id))throw new Error('Unexpected organization response.')
      if(active){setStats(summary);setAgents(devices);setEnrollments(tokens)}
    }).catch(e=>{if(active)setError(errorMessage(e))}).finally(()=>{if(active)setBusy(false)})
    return()=>{active=false}
  },[base,allowed,id,revision,search,agentOffset,tokenOffset,request])
  const refresh=()=>{setRevoking('');setRevision(v=>v+1)}
  function saved(message:string){setNotice(message);refresh()}
  return <><section className="page-heading cc-heading"><div><h1>Endpoint agents</h1><p>{organization?.name||'Organization endpoint control plane'} · Enrollment and measured heartbeats</p></div>{allowed&&<div className="cc-controls"><button className="button secondary" disabled={busy} onClick={refresh}><RefreshCw size={16} className={busy?'spin':''}/> Refresh</button>{manage&&!issuing&&<button className="button primary" onClick={()=>{setIssuing(true);setNotice('')}}><KeyRound size={16}/> Issue enrollment token</button>}</div>}</section>
    {!organization?<section className="panel empty"><Monitor size={30}/><h2>No organization selected</h2><Link className="button primary" to="/identity">Manage organizations</Link></section>:!allowed?<section className="panel empty"><LockKeyhole size={30}/><h2>Endpoint inventory restricted</h2><p>Your role cannot view enrolled agents or enrollment credentials.</p></section>:<>
      {notice&&<p className="form-success" role="status">{notice}</p>}
      <div className="endpoint-summary">{[{title:'Enrolled records',value:stats?.enrolled,icon:Monitor,description:'Includes retained history'},{title:'Online',value:stats?.online,icon:Wifi,description:'Heartbeat within 120 sec'},{title:'Offline',value:stats?.offline,icon:WifiOff,description:'Valid agent, heartbeat stale'},{title:'Pending enrollments',value:stats?.pending_enrollments,icon:KeyRound,description:'Unused, valid tokens'}].map(item=><section className="metric endpoint-metric" key={item.title}><div className="metric-icon"><item.icon size={20}/></div><span className="metric-label">{item.title}</span><strong className="cc-number">{item.value??'—'}</strong><small>{item.description}</small></section>)}</div>
      <section className="panel asset-notice"><Activity className="accent" size={22}/><div><strong>Local lab agents</strong><p className="muted-copy">Online means a recent accepted heartbeat, not proof of protection. No scanning, remote commands or real event collection. Optional synthetic tests appear in Security events. {stats&&'Awaiting heartbeat: '+stats.never_seen+' · Blocked or expired: '+(stats.authorization_invalid+stats.credential_expired)+' · Revoked: '+stats.revoked+'.'}</p></div>{!manage&&<span className="pill">Read only</span>}</section>
      {issuing&&<IssueForm base={base} onClose={()=>setIssuing(false)} onIssued={()=>{setTokenOffset(0);saved('One-time enrollment token created.')}}/>}
      {error&&<p className="form-error" role="alert">{error}</p>}
      {busy&&<p className="cc-empty" role="status">Loading endpoint status…</p>}
      <section className="panel endpoint-list"><div className="panel-head"><div><h2>Enrolled agents</h2><p>Connection state is calculated from server-received heartbeats. Refresh to update.</p></div><Monitor size={20} className="accent"/></div>
        <form className="endpoint-search" onSubmit={e=>{e.preventDefault();setSearch(draft);setAgentOffset(0)}}><label>Search enrolled assets<input aria-label="Search enrolled assets" maxLength={120} value={draft} onChange={e=>setDraft(e.target.value)} placeholder="Asset name"/></label><button className="button secondary" type="submit"><Search size={15}/> Search</button></form>
        {agents&&<>{agents.items.length?<ul className="endpoint-records">{agents.items.map(agent=><li key={agent.id}>
          <div className="endpoint-record-main"><div className="endpoint-record-name"><div className="metric-icon"><Monitor size={18}/></div><div><strong>{agent.asset_name}</strong><small>{label(agent.platform)} · v{agent.agent_version} · Revision {agent.asset_version}</small></div></div><div className="endpoint-record-field"><span>Last heartbeat (UTC)</span><strong>{agent.last_seen?assetTimestamp(agent.last_seen):'Not received'}</strong></div><div className="endpoint-record-field"><span>Credential expires (UTC)</span><strong>{assetTimestamp(agent.credential_expires_at)}</strong></div><ConnectionStatus status={agent.status}/></div>
          <details className="endpoint-record-details"><summary>Agent details</summary><dl className="asset-facts"><div><dt>Agent ID</dt><dd className="asset-id">{agent.id}</dd></div><div><dt>Approval ID</dt><dd className="asset-id">{agent.authorization_id}</dd></div><div><dt>Enrolled</dt><dd>{assetTimestamp(agent.enrolled_at)}</dd></div><div><dt>Heartbeat sequence</dt><dd>{agent.last_sequence}</dd></div>{agent.revocation_reason&&<div><dt>Revocation reason</dt><dd>{agent.revocation_reason}</dd></div>}</dl></details>
          {manage&&agent.status!=='revoked'&&revoking!==agent.id&&<button className="button secondary" onClick={()=>setRevoking(agent.id)}>Revoke agent</button>}{revoking===agent.id&&<RevokeForm path={base+'/'+agent.id+'/revoke'} version={agent.version} kind="agent" onSaved={()=>saved('Agent credential revoked.')} onClose={()=>setRevoking('')}/>}
        </li>)}</ul>:<div className="asset-empty"><Monitor size={27} className="accent"/><h3>No enrolled agents</h3><p className="muted-copy">Issue a token and enroll a consenting lab asset.</p></div>}<Paging page={agents} onChange={setAgentOffset}/></>}
      </section>
      <section className="panel endpoint-list"><div className="panel-head"><div><h2>Enrollment history</h2><p>Issued token records. Secret values are never returned in this list.</p></div><ClipboardCheck className="accent" size={20}/></div>
        {enrollments&&<>{enrollments.items.length?<ul className="endpoint-records">{enrollments.items.map(token=><li key={token.id}><div className="endpoint-record-main"><div className="endpoint-record-name"><div className="metric-icon"><KeyRound size={18}/></div><div><strong>{token.asset_name}</strong><small>Revision {token.asset_version}</small></div></div><div className="endpoint-record-field"><span>Issued (UTC)</span><strong>{assetTimestamp(token.issued_at)}</strong></div><div className="endpoint-record-field"><span>Expires (UTC)</span><strong>{assetTimestamp(token.expires_at)}</strong></div><ConnectionStatus status={token.status}/></div>{token.revocation_reason&&<p className="muted-copy">Revocation: {token.revocation_reason}</p>}
          {manage&&!token.consumed_at&&!token.revoked_at&&revoking!==token.id&&<button className="button secondary" onClick={()=>setRevoking(token.id)}>Revoke enrollment</button>}{revoking===token.id&&<RevokeForm path={base+'/enrollments/'+token.id+'/revoke'} version={token.version} kind="enrollment" onSaved={()=>saved('Enrollment token revoked.')} onClose={()=>setRevoking('')}/>}</li>)}</ul>:<p className="cc-empty muted-copy">No enrollment tokens issued.</p>}<Paging page={enrollments} onChange={setTokenOffset}/></>}
      </section>
    </>}
  </>
}
