import { useEffect, useState, type FormEvent } from 'react'
import { Archive, ArrowLeft, ArrowRight, ClipboardCheck, LockKeyhole, Monitor, Plus, RefreshCw, Search, Server, ShieldCheck } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useAuth } from './auth'
import { ApiError, errorMessage, type Organization } from './identityApi'
import { approvalLabel, assetQuery, assetTimestamp, categories, dateInputUTC, environments, label, optionalText, scopes, utcDate, type Approval, type ApprovalPage, type Asset, type AssetInput, type AssetPage, type AssetState, type Category, type Environment, type InventorySummary, type Scope } from './assetsApi'

const PAGE_SIZE=20
const emptyAsset:AssetInput={name:'',category:'workstation',environment:'production',owner_reference:'',hostname:null,ip_address:null}

function Status({value}:{value:Asset['authorization_status']|Approval['status']}) {
  return <span className={'asset-status status-'+value}><span className="dot"/> {approvalLabel(value)}</span>
}
function Paginator({offset,hasMore,count,onChange}:{offset:number;hasMore:boolean;count:number;onChange:(offset:number)=>void}) {
  return <div className="pagination"><span className="tiny">{count?String(offset+1)+'–'+String(offset+count):'No records on this page'}</span><button className="button secondary" disabled={offset===0} onClick={()=>onChange(Math.max(0,offset-PAGE_SIZE))}>Previous</button><button className="button secondary" disabled={!hasMore||offset+PAGE_SIZE>10000} onClick={()=>onChange(offset+PAGE_SIZE)}>Next</button></div>
}
function AssetForm({base,asset,onClose,onSaved,reload}:{base:string;asset?:Asset;onClose:()=>void;onSaved:(data:Asset)=>void;reload:()=>void}) {
  const {request}=useAuth()
  const [form,setForm]=useState<AssetInput>(asset??emptyAsset)
  const [busy,setBusy]=useState(false),[error,setError]=useState(''),[conflict,setConflict]=useState(false)
  function field<K extends keyof AssetInput>(key:K,value:AssetInput[K]) {setForm(previous=>({...previous,[key]:value}))}
  async function submit(event:FormEvent) {
    event.preventDefault();setBusy(true);setError('');setConflict(false)
    const data={name:form.name,category:form.category,environment:form.environment,owner_reference:form.owner_reference,hostname:optionalText(form.hostname??''),ip_address:optionalText(form.ip_address??'')}
    try {const result=await request<Asset>(asset?base+'/'+asset.id:base,{method:asset?'PATCH':'POST',body:asset?{...data,expected_version:asset.version}:data});onSaved(result)}
    catch(e){setError(errorMessage(e));setConflict(e instanceof ApiError&&e.status===409)}finally{setBusy(false)}
  }
  return <section className="panel asset-form-panel"><div className="panel-head"><div><h2>{asset?'Edit asset':'Register asset'}</h2><p>Declare a device or service owned or managed by the organization.</p></div><Monitor size={21} className="accent"/></div>
    <form className="form-stack" onSubmit={submit}>
      <div className="asset-form-grid">
        <label>Asset name<input required minLength={2} maxLength={120} value={form.name} onChange={e=>field('name',e.target.value)} placeholder="Office workstation"/></label>
        <label>Owner or team reference<input required minLength={2} maxLength={120} value={form.owner_reference} onChange={e=>field('owner_reference',e.target.value)} placeholder="IT operations"/></label>
        <label>Category<select aria-label="Asset category" value={form.category} onChange={e=>field('category',e.target.value as Category)}>{categories.map(v=><option value={v} key={v}>{label(v)}</option>)}</select></label>
        <label>Environment<select aria-label="Asset environment" value={form.environment} onChange={e=>field('environment',e.target.value as Environment)}>{environments.map(v=><option value={v} key={v}>{label(v)}</option>)}</select></label>
        <label>Declared hostname (optional)<input maxLength={253} value={form.hostname??''} onChange={e=>field('hostname',e.target.value)} placeholder="host.example.test"/></label>
        <label>Declared IP address (optional)<input maxLength={45} value={form.ip_address??''} onChange={e=>field('ip_address',e.target.value)} placeholder="192.0.2.10"/></label>
      </div>
      <p className="cc-info"><LockKeyhole size={16}/>{asset?'Changes to an asset invalidate previous authorization records. New permission must be documented for the updated revision.':'Registration records inventory only. It does not confirm ownership, connect to the host or activate monitoring.'}</p>
      {error&&<p role="alert" className="form-error">{error}</p>}
      {conflict&&<button type="button" className="button secondary" onClick={reload}>Reload record</button>}
      <div className="asset-form-actions"><button type="submit" className="button primary" disabled={busy||conflict}>{busy?'Saving…':asset?'Save asset changes':'Register asset'}</button><button type="button" className="button secondary" onClick={onClose} disabled={busy}>Cancel</button></div>
    </form>
  </section>
}

function ApprovalForm({asset,path,onSaved,onClose,reload}:{asset:Asset;path:string;onSaved:()=>void;onClose:()=>void;reload:()=>void}) {
  const {request}=useAuth()
  const [scope,setScope]=useState<Scope>('inventory_review'),[purpose,setPurpose]=useState(''),[reference,setReference]=useState('')
  const [start,setStart]=useState(''),[expiry,setExpiry]=useState(()=>dateInputUTC(new Date(Date.now()+30*86400000))),[attested,setAttested]=useState(false)
  const [busy,setBusy]=useState(false),[error,setError]=useState(''),[conflict,setConflict]=useState(false)
  async function approve(event:FormEvent) {
    event.preventDefault();setBusy(true);setError('');setConflict(false)
    try {
      await request<Approval>(path,{method:'POST',body:{scope,purpose,evidence_reference:reference,
        valid_from:start?utcDate(start):null,expires_at:utcDate(expiry),attested,expected_version:asset.version}})
      onSaved()
    }catch(e){setError(errorMessage(e));setConflict(e instanceof ApiError&&e.status===409)}finally{setBusy(false)}
  }
  return <section className="asset-subform"><h3>Record documented authorization</h3>
    <form className="form-stack" onSubmit={approve}>
      <label>Approved scope<select value={scope} onChange={e=>setScope(e.target.value as Scope)}>{scopes.map(v=><option key={v} value={v} disabled={v!=='inventory_review'&&!asset.hostname&&!asset.ip_address}>{label(v)}</option>)}</select></label>
      <label>Purpose<input required minLength={5} maxLength={250} value={purpose} onChange={e=>setPurpose(e.target.value)} placeholder="Approved purpose for this asset"/></label>
      <label>Evidence reference<input required minLength={2} maxLength={100} pattern="[A-Za-z0-9][A-Za-z0-9._\-]*" value={reference} onChange={e=>setReference(e.target.value)} placeholder="IT-2026-001"/><small>Internal ticket or approval reference only. No URLs, credentials or private documents.</small></label>
      <div className="asset-form-grid"><label>Valid from (UTC, optional)<input type="datetime-local" value={start} onChange={e=>setStart(e.target.value)}/><small>Leave blank to start when saved.</small></label><label>Expires at (UTC)<input type="datetime-local" required value={expiry} onChange={e=>setExpiry(e.target.value)}/><small>Maximum 365 days from recording.</small></label></div>
      <label className="asset-attest"><input type="checkbox" required checked={attested} onChange={e=>setAttested(e.target.checked)}/><span>I confirm that documented permission exists for this specific asset revision and scope.</span></label>
      <p className="cc-info"><ShieldCheck size={16}/> CyberShield records this attestation but does not independently verify the evidence or perform any security operation.</p>
      {error&&<p role="alert" className="form-error">{error}</p>}
      {conflict&&<button className="button secondary" type="button" onClick={reload}>Reload asset</button>}
      <div className="asset-form-actions"><button type="submit" className="button primary" disabled={!attested||busy||conflict}>{busy?'Saving…':'Save authorization'}</button><button type="button" className="button secondary" disabled={busy} onClick={onClose}>Cancel</button></div>
    </form></section>
}
function RevokeForm({approval,path,onSaved,onClose}:{approval:Approval;path:string;onSaved:()=>void;onClose:()=>void}) {
  const {request}=useAuth()
  const [reason,setReason]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState('')
  async function revoke(e:FormEvent) {
    e.preventDefault();setBusy(true);setError('')
    try{await request<Approval>(path+'/'+approval.id+'/revoke',{method:'POST',body:{reason,expected_version:approval.version}});onSaved()}
    catch(e){setError(errorMessage(e))}finally{setBusy(false)}
  }
  return <form className="form-stack revoke-form" onSubmit={revoke}><label>Revocation reason<input required minLength={3} maxLength={250} value={reason} onChange={e=>setReason(e.target.value)}/></label>{error&&<p className="form-error" role="alert">{error}</p>}<div className="asset-form-actions"><button className="button danger" disabled={busy} type="submit">Confirm revocation</button><button className="button secondary" disabled={busy} type="button" onClick={onClose}>Cancel</button></div></form>
}

function Detail({base,assetId,canManage,canApprove,revision,onChanged,onBack}:{base:string;assetId:string;canManage:boolean;canApprove:boolean;revision:number;onChanged:()=>void;onBack:()=>void}) {
  const {request}=useAuth()
  const [asset,setAsset]=useState<Asset|null>(null),[history,setHistory]=useState<ApprovalPage|null>(null),[offset,setOffset]=useState(0),[error,setError]=useState(''),[busy,setBusy]=useState(false)
  const [editing,setEditing]=useState(false),[approving,setApproving]=useState(false),[archiving,setArchiving]=useState(false),[revoking,setRevoking]=useState(''),[notice,setNotice]=useState(''),[archiveBusy,setArchiveBusy]=useState(false)
  const path=base+'/'+assetId, authPath=path+'/authorizations'
  useEffect(()=>{
    let active=true
    setBusy(true);setError('');setHistory(null);setAsset(null)
    void Promise.all([request<Asset>(path),request<ApprovalPage>(authPath+'?limit='+PAGE_SIZE+'&offset='+offset)]).then(([record,records])=>{
      if(record.id!==assetId||records.items.some(item=>item.asset_id!==assetId||item.organization_id!==record.organization_id))throw new Error('Unexpected asset response.')
      if(active){setAsset(record);setHistory(records)}
    }).catch(e=>{if(active)setError(errorMessage(e))}).finally(()=>{if(active)setBusy(false)})
    return()=>{active=false}
  },[path,authPath,assetId,offset,revision,request])
  function changed(message:string){setEditing(false);setApproving(false);setArchiving(false);setRevoking('');setOffset(0);setNotice(message);onChanged()}
  const reload=()=>{setEditing(false);setApproving(false);setArchiving(false);setRevoking('');onChanged()}
  async function archive() {
    if(!asset)return
    setArchiveBusy(true);setError('')
    try{await request<Asset>(path+'/archive',{method:'POST',body:{expected_version:asset.version}});changed('Asset archived. Authorization history retained.')}
    catch(e){setError(errorMessage(e))}finally{setArchiveBusy(false)}
  }
  return <div className="asset-detail"><div className="asset-detail-tools"><button className="button secondary asset-back" onClick={onBack}><ArrowLeft size={16}/> Back to inventory</button><button className="button secondary" onClick={reload} disabled={busy}><RefreshCw size={15}/> Refresh detail</button></div>
    {notice&&<p role="status" className="form-success">{notice}</p>}
    {error&&<div className="panel cc-empty"><p className="form-error" role="alert">{error}</p><button className="button secondary" onClick={reload}>Reload detail</button></div>}
    {busy&&!asset&&<section className="panel cc-empty" role="status">Loading asset details…</section>}
    {asset&&<>
      <section className="panel"><div className="asset-detail-heading"><div><div className="asset-title"><Monitor className="accent" size={24}/><h2>{asset.name}</h2></div><p className="muted-copy">Revision {asset.version} · {label(asset.state)}</p></div><Status value={asset.authorization_status}/></div>
        <dl className="asset-facts"><div><dt>Category</dt><dd>{label(asset.category)}</dd></div><div><dt>Environment</dt><dd>{label(asset.environment)}</dd></div><div><dt>Owner / team</dt><dd>{asset.owner_reference}</dd></div><div><dt>Hostname</dt><dd>{asset.hostname||'Not declared'}</dd></div><div><dt>IP address</dt><dd>{asset.ip_address||'Not declared'}</dd></div><div><dt>Security monitoring</dt><dd>Not connected · <Link className="inline-link" to="/endpoints">Agent status <ArrowRight size={12}/></Link></dd></div><div><dt>Updated (UTC)</dt><dd>{assetTimestamp(asset.updated_at)}</dd></div><div><dt>Asset ID</dt><dd className="asset-id">{asset.id}</dd></div></dl>
        {canManage&&asset.state==='registered'&&!editing&&<div className="asset-form-actions"><button className="button secondary" onClick={()=>{setEditing(true);setArchiving(false);setApproving(false)}}>Edit asset</button><button className="button danger" onClick={()=>{setArchiving(true);setEditing(false);setApproving(false)}}><Archive size={15}/> Archive asset</button></div>}
        {archiving&&<div className="asset-subform"><p className="muted-copy">Archiving is permanent in Phase 4. The asset is excluded from registered totals and its authorization records are no longer effective.</p><div className="asset-form-actions"><button className="button danger" disabled={archiveBusy} onClick={archive}>Confirm archive</button><button className="button secondary" onClick={()=>setArchiving(false)} disabled={archiveBusy}>Cancel</button></div></div>}
      </section>
      {editing&&<AssetForm key={asset.version} base={base} asset={asset} onClose={()=>setEditing(false)} onSaved={()=>changed('Asset changes saved.')} reload={reload}/>}
      <section className="panel"><div className="panel-head asset-detail-heading"><div><h2>Authorization history</h2><p>Recorded permissions for this asset only. Times shown in UTC.</p></div>{canApprove&&asset.state==='registered'&&!approving&&<button className="button primary" onClick={()=>{setApproving(true);setEditing(false);setArchiving(false)}}><Plus size={16}/> Record authorization</button>}</div>
        {approving&&<ApprovalForm key={asset.version} asset={asset} path={authPath} onSaved={()=>changed('Authorization recorded.')} onClose={()=>setApproving(false)} reload={reload}/>}
        {history&&<>{!history.items.length?<p className="cc-empty muted-copy">No authorization records for this asset.</p>:<ul className="approval-list">{history.items.map(record=><li key={record.id}><div className="approval-heading"><div><strong>{label(record.scope)}</strong><small>{record.evidence_reference} · Asset revision {record.asset_version} · {record.asset_name}</small></div><Status value={record.status}/></div><p>{record.purpose}</p><dl className="asset-facts approval-facts"><div><dt>Declared target</dt><dd>{[record.target_hostname,record.target_ip_address].filter(Boolean).join(' · ')||'No network target declared'}</dd></div><div><dt>Valid from</dt><dd>{assetTimestamp(record.valid_from)}</dd></div><div><dt>Expires</dt><dd>{assetTimestamp(record.expires_at)}</dd></div><div><dt>Recorded by (account ID)</dt><dd className="asset-id">{record.approved_by}</dd></div>{record.revocation_reason&&<><div><dt>Revocation reason</dt><dd>{record.revocation_reason}</dd></div><div><dt>Revoked at</dt><dd>{record.revoked_at?assetTimestamp(record.revoked_at):"—"}</dd></div><div><dt>Revoked by (account ID)</dt><dd className="asset-id">{record.revoked_by}</dd></div></>}</dl>{canApprove&&record.status!=='revoked'&&revoking!==record.id&&<button className="button secondary" onClick={()=>setRevoking(record.id)}>Revoke authorization</button>}{revoking===record.id&&<RevokeForm approval={record} path={authPath} onSaved={()=>changed('Authorization revoked.')} onClose={()=>setRevoking('')}/>}</li>)}</ul>}<Paginator offset={offset} hasMore={history.has_more} count={history.items.length} onChange={setOffset}/></>}
      </section>
    </>}
  </div>
}

export default function Assets({organization}:{organization?:Organization}) {
  const {request}=useAuth()
  const allowed=organization?.permissions.includes('inventory:read')??false
  const canManage=organization?.permissions.includes('inventory:manage')??false
  const canApprove=organization?.permissions.includes('authorizations:manage')??false
  const base=organization?'/organizations/'+organization.id+'/assets':''
  const [draftSearch,setDraftSearch]=useState(''),[search,setSearch]=useState(''),[state,setState]=useState<AssetState|'all'>('registered'),[category,setCategory]=useState<Category|''>('')
  const [offset,setOffset]=useState(0),[revision,setRevision]=useState(0),[page,setPage]=useState<AssetPage|null>(null),[stats,setStats]=useState<InventorySummary|null>(null),[error,setError]=useState(''),[loading,setLoading]=useState(false)
  const [creating,setCreating]=useState(false),[selected,setSelected]=useState<string|null>(null),[notice,setNotice]=useState('')
  useEffect(()=>{
    let active=true
    setPage(null);setStats(null);setError('')
    if(!base||!allowed)return
    setLoading(true)
    void Promise.all([request<AssetPage>(base+'?'+assetQuery(search,state,category,PAGE_SIZE,offset)),request<InventorySummary>(base+'/summary')]).then(([result,summary])=>{
      if(summary.organization_id!==organization?.id||result.items.some(a=>a.organization_id!==organization?.id))throw new Error('Unexpected organization response.')
      if(active){setPage(result);setStats(summary)}
    }).catch(e=>{if(active)setError(errorMessage(e))}).finally(()=>{if(active)setLoading(false)})
    return()=>{active=false}
  },[base,allowed,search,state,category,offset,revision,request,organization?.id])
  const reload=()=>setRevision(v=>v+1)
  return <><section className="page-heading cc-heading"><div><h1>Assets &amp; endpoints</h1><p>{organization?.name||'Organization inventory'} · Declared assets and documented permission</p></div>{allowed&&!selected&&<div className="cc-controls"><button className="button secondary" onClick={reload} disabled={loading}><RefreshCw size={16} className={loading?'spin':''}/> Refresh</button>{canManage&&!creating&&<button className="button primary" onClick={()=>{setCreating(true);setNotice('')}}><Plus size={16}/> Register asset</button>}</div>}</section>
    {!organization?<section className="panel empty"><Monitor size={30}/><h2>No organization selected</h2><Link className="button primary" to="/identity">Manage organizations</Link></section>:!allowed?<section className="panel empty"><LockKeyhole size={30}/><h2>Asset inventory restricted</h2><p>Your role cannot view organization asset records or their authorization history.</p></section>:selected?<Detail key={selected} base={base} assetId={selected} canManage={canManage} canApprove={canApprove} revision={revision} onChanged={reload} onBack={()=>{setSelected(null);reload()}}/>:<>
      {notice&&<p className="form-success" role="status">{notice}</p>}
      <div className="asset-summary">
        {([{title:'Registered assets',value:stats?.registered,icon:Monitor,description:'Current inventory'},{title:'Documented permission',value:stats?.documented,icon:ClipboardCheck,description:'Active approval, current revision'},{title:'Archived assets',value:stats?.archived,icon:Archive,description:'Retained for history'}]).map(item=><section className="metric asset-summary-card" key={item.title}><div className="metric-icon"><item.icon size={20}/></div><span className="metric-label">{item.title}</span><strong className="cc-number">{item.value??'—'}</strong><small>{item.description}</small></section>)}
      </div>
      <div className="panel asset-notice"><Server className="accent" size={21}/><div><strong>Inventory only · Monitoring not connected</strong><p className="muted-copy">Assets and permissions are declared by authorized members. No device is contacted from inventory. See Endpoint agents for separate lab enrollment and heartbeat status.</p></div>{!canManage&&<span className="pill">Read only</span>}</div>
      {creating&&<AssetForm base={base} onClose={()=>setCreating(false)} reload={reload} onSaved={record=>{setCreating(false);setSelected(record.id);setNotice('Asset registered.');reload()}}/>}
      <section className="panel asset-list-panel"><div className="panel-head"><div><h2>Asset inventory</h2><p>Search and filter declared devices and services.</p></div></div>
        <form className="asset-filters" onSubmit={e=>{e.preventDefault();setSearch(draftSearch);setOffset(0)}}>
          <label><span>Search assets</span><div className="asset-search"><Search size={16}/><input aria-label="Search assets" maxLength={120} placeholder="Name, hostname, IP or team" value={draftSearch} onChange={e=>setDraftSearch(e.target.value)}/></div></label>
          <label><span>Category</span><select aria-label="Filter category" value={category} onChange={e=>{setCategory(e.target.value as Category|'');setOffset(0)}}><option value="">All categories</option>{categories.map(v=><option value={v} key={v}>{label(v)}</option>)}</select></label>
          <label><span>Inventory state</span><select aria-label="Inventory state" value={state} onChange={e=>{setState(e.target.value as AssetState|'all');setOffset(0)}}><option value="registered">Registered</option><option value="archived">Archived</option><option value="all">All states</option></select></label>
          <button className="button secondary" type="submit">Search</button>
        </form>
        {error&&<p className="form-error" role="alert">{error}</p>}
        {loading&&<p className="cc-empty" role="status">Loading inventory…</p>}
        {page&&<>{page.items.length?<div className="table-scroll"><table className="identity-table asset-table"><thead><tr><th>Asset</th><th>Category</th><th>Environment</th><th>Authorization</th><th>Actions</th></tr></thead><tbody>{page.items.map(asset=><tr key={asset.id}><td><strong>{asset.name}</strong><small>{asset.hostname||asset.ip_address||asset.owner_reference}</small></td><td><span className="asset-mobile-label">Category</span>{label(asset.category)}</td><td><span className="asset-mobile-label">Environment</span>{label(asset.environment)}</td><td><span className="asset-mobile-label">Authorization</span><Status value={asset.authorization_status}/></td><td><button className="button secondary" aria-label={'View '+asset.name} onClick={()=>{setSelected(asset.id);setCreating(false);setNotice('')}}>View <ArrowRight size={14}/></button></td></tr>)}</tbody></table></div>:<div className="asset-empty"><Monitor size={27} className="accent"/><h3>No matching assets</h3><p className="muted-copy">Register an asset or change your filters.</p></div>}<Paginator offset={offset} hasMore={page.has_more} count={page.items.length} onChange={setOffset}/></>}
      </section>
    </>}
  </>
}
