import {useEffect,useState,type FormEvent} from 'react'
import {Link} from 'react-router-dom'
import {Activity,ArrowRight,Clock,Database,FlaskConical,History,LockKeyhole,Radar,RefreshCw,Search,ShieldCheck,TriangleAlert} from 'lucide-react'
import {useAuth} from './auth'
import {errorMessage,type Organization} from './identityApi'
import {assetTimestamp,label} from './assetsApi'
import type {Page} from './endpointsApi'
import {defaultFilters,matchQuery,referenceValid,sourceLabel,statusLabel,type CatalogEntry,type Evaluation,type Filters,type Indicator,type Match,type SourceKind,type Summary} from './intelligenceApi'

const SIZE=15
function Status({indicator}:{indicator:Indicator}){
  return <span className={'pill '+(indicator.status==='active'?'intel-active':indicator.status==='expired'?'event-warning':'')}>{statusLabel(indicator.status)}</span>
}
function Editor({base,orgId,entry,current,onClose,onSaved}:{base:string;orgId:string;entry:CatalogEntry;current?:Indicator;onClose:()=>void;onSaved:(message:string)=>void}){
  const {request}=useAuth()
  const final=current?.revision===9
  const [source,setSource]=useState<SourceKind>(current?.source_kind??'lab_catalog'),[reference,setReference]=useState(current?.source_reference??''),[days,setDays]=useState(current?.valid_days??7)
  const [enabled,setEnabled]=useState(final?false:current?.enabled??true),[consent,setConsent]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState('')
  async function save(e:FormEvent){
    e.preventDefault();if(!referenceValid(reference)||!consent||busy)return
    setBusy(true);setError('')
    try{const r=await request<Indicator>(base+'/indicators/'+entry.fixture_type,{method:'POST',body:{source_kind:source,source_reference:reference,expected_revision:current?.revision??0,enabled,valid_days:days,synthetic:true}});if(r.organization_id!==orgId||r.fixture_type!==entry.fixture_type)throw new Error('Unexpected indicator response.');onSaved('Indicator revision '+r.revision+' published.');onClose()}catch(e){setError(errorMessage(e))}finally{setBusy(false)}
  }
  return <section className="panel detection-panel" aria-label="Indicator editor"><div className="panel-head"><div><h2>{current?'Publish next revision':'Publish indicator'}</h2><p>{entry.title} · {label(entry.source_family)} · Revision {(current?.revision??0)+1} of 10</p></div><Radar size={22} className="accent"/></div>
    <form className="form-stack" onSubmit={save}>
      <div className="intel-form-grid"><label>Provenance source<select value={source} disabled={busy} onChange={e=>setSource(e.target.value as SourceKind)}><option value="lab_catalog">Lab catalog</option><option value="lab_review">Manual lab review</option></select></label><label>Lab reference<input value={reference} disabled={busy} onChange={e=>setReference(e.target.value)} placeholder="LAB-REVIEW-01" required maxLength={60} pattern={"LAB-[A-Z0-9][A-Z0-9\\-]{0,55}"}/></label><label>Validity period<select value={days} disabled={busy} onChange={e=>setDays(Number(e.target.value))}>{[1,7,14,30].map(d=><option value={d} key={d}>{d} {d===1?'day':'days'}</option>)}</select></label></div>
      <p className="muted-copy">Use an invented LAB-prefixed reference (uppercase letters, digits and hyphens). No real indicators, URLs or sensitive evidence. Every publication creates an immutable revision; the previous one is superseded.</p>
      {final&&<div className="cc-info"><LockKeyhole size={17}/><span>The final revision is reserved for disabling this indicator.</span></div>}
      <label className="asset-attest"><input type="checkbox" checked={enabled} disabled={busy||final} onChange={e=>setEnabled(e.target.checked)}/><span>Enabled for synthetic matching until expiration</span></label>
      <label className="asset-attest"><input type="checkbox" checked={consent} disabled={busy} onChange={e=>setConsent(e.target.checked)}/><span>I confirm this is an invented laboratory indicator and provenance reference.</span></label>
      {error&&<p role="alert" className="form-error">{error}</p>}
      <div className="asset-form-actions"><button className="button primary" disabled={busy||!consent||!referenceValid(reference)} type="submit">{busy?'Publishing…':'Save indicator revision'}</button><button className="button secondary" type="button" disabled={busy} onClick={onClose}>Cancel</button></div>
    </form>
  </section>
}
function IndicatorHistory({base,orgId,kind,onClose,refreshKey}:{base:string;orgId:string;kind:string;onClose:()=>void;refreshKey:number}){
  const {request}=useAuth(),[rows,setRows]=useState<Indicator[]|null>(null),[error,setError]=useState('')
  useEffect(()=>{let active=true;setRows(null);setError('');void request<{organization_id:string;fixture_type:string;revisions:Indicator[]}>(base+'/indicators/'+kind+'/history').then(r=>{if(r.organization_id!==orgId||r.fixture_type!==kind)throw new Error('Unexpected history response.');if(active)setRows(r.revisions)}).catch(e=>{if(active)setError(errorMessage(e))});return()=>{active=false}},[base,kind,orgId,request,refreshKey])
  return <section className="panel detection-panel"><div className="panel-head"><div><h2>Indicator revision history</h2><p>{rows?.[0]?.title??'Immutable provenance'}</p></div><button className="button secondary" onClick={onClose}>Close history</button></div>{error&&<p role="alert" className="form-error">{error}</p>}{rows?<ol className="vuln-history intel-history">{rows.map(row=><li key={row.id}><div className="row-between"><strong>Revision {row.revision} · {sourceLabel(row.source_kind)}</strong><Status indicator={row}/></div><p><code>{row.source_reference}</code> · {row.enabled?'Enabled':'Disabled'} · {row.valid_days} days</p><small>Published {assetTimestamp(row.created_at)} · Expires {assetTimestamp(row.expires_at)}</small><small>Actor {row.created_by} · Revision ID {row.id}</small></li>)}</ol>:!error&&<p role="status">Loading history…</p>}</section>
}
function Evidence({base,orgId,id,onClose,refreshKey}:{base:string;orgId:string;id:string;onClose:()=>void;refreshKey:number}){
  const {request}=useAuth(),[row,setRow]=useState<Match|null>(null),[error,setError]=useState('')
  useEffect(()=>{let active=true;setRow(null);setError('');void request<Match>(base+'/matches/'+id).then(r=>{if(r.organization_id!==orgId||r.id!==id)throw new Error('Unexpected evidence response.');if(active)setRow(r)}).catch(e=>{if(active)setError(errorMessage(e))});return()=>{active=false}},[base,orgId,id,request,refreshKey])
  return <section className="panel detection-panel" aria-label="Match evidence"><div className="panel-head"><div><h2>Match evidence</h2><p>{row?.title??'Immutable synthetic record'}</p></div><button className="button secondary" onClick={onClose}>Close evidence</button></div>
    {error&&<p role="alert" className="form-error">{error}</p>}
    {row?<><div className="vuln-badges"><span className="pill">{label(row.source_family)}</span><span className={'pill '+(row.severity==='warning'?'event-warning':'')}>{label(row.severity)}</span><span className={'pill '+(row.retained?'intel-active':'')}>{row.retained?'Source event retained':'Source event no longer retained'}</span></div>
      <div className="cc-info"><ShieldCheck size={18}/><span>Exact synthetic fixture match; not a verified compromise or threat. The recorded provenance remains linked to its original indicator revision.</span></div>
      <dl className="asset-facts intel-facts"><div><dt>Asset</dt><dd>{row.asset_name} · Revision {row.asset_version}</dd></div><div><dt>Indicator revision</dt><dd>{row.indicator_revision} · {sourceLabel(row.source_kind)}</dd></div><div><dt>Provenance reference</dt><dd>{row.source_reference}</dd></div><div><dt>Event type</dt><dd>{label(row.event_type)}</dd></div><div><dt>Event received</dt><dd>{assetTimestamp(row.received_at)}</dd></div><div><dt>Matched at</dt><dd>{assetTimestamp(row.matched_at)}</dd></div><div><dt>Original event ID</dt><dd className="asset-id">{row.event_id}</dd></div><div><dt>Source ID</dt><dd className="asset-id">{row.source_id}</dd></div><div><dt>Exact approval</dt><dd className="asset-id">{row.authorization_id}</dd></div><div><dt>Asset ID</dt><dd className="asset-id">{row.asset_id}</dd></div><div><dt>Indicator ID</dt><dd className="asset-id">{row.indicator_id}</dd></div><div><dt>Matched by</dt><dd className="asset-id">{row.matched_by}</dd></div></dl>
    </>:!error&&<p role="status">Loading evidence…</p>}
  </section>
}
export default function ThreatIntelligence({organization}:{organization?:Organization}){
  const {request}=useAuth(),id=organization?.id,base=id?'/organizations/'+id+'/intelligence':''
  const allowed=organization?.permissions.includes('intelligence:read')??false,manage=organization?.permissions.includes('intelligence:manage')??false,canEvaluate=organization?.permissions.includes('intelligence:evaluate')??false
  const [stats,setStats]=useState<Summary|null>(null),[catalog,setCatalog]=useState<CatalogEntry[]>([]),[indicators,setIndicators]=useState<Indicator[]>([]),[matches,setMatches]=useState<Page<Match>|null>(null)
  const [draft,setDraft]=useState<Filters>(defaultFilters),[filters,setFilters]=useState<Filters>(defaultFilters),[offset,setOffset]=useState(0),[revision,setRevision]=useState(0),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('')
  const [editing,setEditing]=useState(''),[history,setHistory]=useState(''),[selected,setSelected]=useState('')
  const [confirm,setConfirm]=useState(false),[evaluating,setEvaluating]=useState(false),[evalError,setEvalError]=useState(''),[receipt,setReceipt]=useState<Evaluation|null>(null)
  useEffect(()=>{let active=true;setStats(null);setMatches(null);setError('')
    if(!base||!allowed)return
    setBusy(true);void Promise.all([request<Summary>(base+'/summary'),request<CatalogEntry[]>(base+'/catalog'),request<Indicator[]>(base+'/indicators'),request<Page<Match>>(base+'/matches?'+matchQuery(filters,SIZE,offset))]).then(([s,c,i,m])=>{
      if(s.organization_id!==id||s.live_feeds!==false||i.some(x=>x.organization_id!==id)||m.items.some(x=>x.organization_id!==id))throw new Error('Unexpected organization response.')
      if(active){setStats(s);setCatalog(c);setIndicators(i);setMatches(m)}
    }).catch(e=>{if(active)setError(errorMessage(e))}).finally(()=>{if(active)setBusy(false)})
    return()=>{active=false}
  },[base,id,allowed,request,revision,filters,offset])
  function refresh(message?:string){if(message)setNotice(message);setRevision(v=>v+1)}
  function field<K extends keyof Filters>(key:K,value:Filters[K]){setDraft(v=>({...v,[key]:value}))}
  async function evaluate(e:FormEvent){
    e.preventDefault();if(!canEvaluate||!confirm||evaluating)return
    setEvaluating(true);setEvalError('');setReceipt(null)
    try{const r=await request<Evaluation>(base+'/evaluate',{method:'POST',body:{confirm:true}});if(r.organization_id!==id)throw new Error('Unexpected organization response.');setReceipt(r);setConfirm(false);setOffset(0);setSelected('');refresh()}catch(e){setEvalError(errorMessage(e))}finally{setEvaluating(false)}
  }
  const editEntry=catalog.find(x=>x.fixture_type===editing)
  return <>
    <section className="page-heading cc-heading"><div><h1>Threat intelligence</h1><p>{organization?.name||'Organization workspace'} · Defensive synthetic matching</p></div>{allowed&&<button className="button secondary" disabled={busy} onClick={()=>refresh()}><RefreshCw className={busy?'spin':''} size={16}/> Refresh</button>}</section>
    {manage&&<details className="panel ops"><summary>Import a synthetic indicator feed</summary>
      <p>Review a JSON array of up to six laboratory indicators. A revision conflict rolls back the entire batch.</p>
      <form onSubmit={async e=>{
        e.preventDefault()
        const input=new FormData(e.currentTarget).get('feed')
        if(typeof input!=='string'||!window.confirm('Publish this reviewed synthetic feed?'))return
        try{
          const body=JSON.parse(input)
          if(!Array.isArray(body)||body.length<1||body.length>6)throw Error()
          await request(base+'/feed',{method:'POST',body})
          refresh('Synthetic feed imported.')
        }catch{setEvalError('Feed rejected. Check fixture types and expected revisions.')}
      }}>
       <textarea name="feed" aria-label="Synthetic indicator JSON" required maxLength={8000} rows={5}/>
       <button disabled={busy}>Publish feed</button>
      </form>
    </details>}
    {!id?<section className="panel empty"><Radar size={30}/><h2>Choose an organization</h2><Link className="button secondary" to="/identity">Manage organizations</Link></section>:!allowed?<section className="panel restricted-note"><LockKeyhole size={24}/><div><strong>Threat intelligence restricted</strong><p>Your role cannot access indicator or match records.</p></div></section>:<>
      <div className="cc-info"><FlaskConical size={19}/><span>Fixed invented indicators only. No external feeds, live IOC lookup, network requests to indicators, real threat identification or automated response.</span></div>
      {notice&&<p className="form-success" role="status">{notice}</p>}
      <div className="endpoint-summary intel-metrics">{[{title:'Active indicators',value:stats?.active,icon:Radar,description:'Current enabled revisions'},{title:'Expired indicators',value:stats?.expired,icon:Clock,description:'Excluded from matching'},{title:'Retained matches',value:stats?.matches,icon:Database,description:'Immutable fixture evidence'},{title:'Warning matches',value:stats?.warning_matches,icon:TriangleAlert,description:'Synthetic warning events'}].map(m=><section className="metric endpoint-metric" key={m.title}><div className="metric-icon"><m.icon size={20}/></div><span className="metric-label">{m.title}</span><strong className="cc-number">{m.value??'—'}</strong><small>{m.description}</small></section>)}</div>
      {error&&<p className="form-error" role="alert">{error}</p>}{busy&&<p className="cc-empty" role="status">Loading intelligence records…</p>}
      {stats&&<div className="network-overview-grid"><section className="panel"><div className="panel-head"><div><h2>Match distribution</h2><p>{stats.matches} retained records · Synthetic only</p></div><Activity className="accent" size={20}/></div><div className="network-bars">{([{label:'Endpoint fixtures',value:stats.endpoint_matches,cls:'network-tcp'},{label:'Network fixtures',value:stats.network_matches,cls:'network-udp'}]).map(s=><div key={s.label}><div className="row-between"><strong>{s.label}</strong><span>{s.value}</span></div><div className="network-bar-track"><div className={'network-bar '+s.cls} style={{width:(stats.matches?100*s.value/stats.matches:0)+'%'}}/></div></div>)}</div><div className="form-divider"/><div className="row-between"><span className="muted-copy">Published / disabled indicators</span><strong>{stats.indicators} / {stats.disabled}</strong></div></section>
      <section className="panel network-retention"><div className="panel-head"><div><h2>Matching capacity</h2><p>{stats.matches} / {stats.match_limit} retained matches</p></div><Database className="accent" size={20}/></div><progress value={stats.matches} max={stats.match_limit} aria-label="Intelligence evidence storage"/><p className="muted-copy">At most {stats.run_limit} new matches/run, prior 24 hours. Evidence is retained without automatic eviction. At capacity, new matching stops.</p></section></div>}
      {canEvaluate&&<section className="panel detection-panel"><div className="panel-head"><div><h2>Evaluate authorized fixtures</h2><p>Check active indicators against retained records with current lab source approval.</p></div><Radar className="accent" size={22}/></div><form className="form-stack" onSubmit={evaluate}><label className="asset-attest"><input type="checkbox" disabled={evaluating} checked={confirm} onChange={e=>setConfirm(e.target.checked)}/><span>Confirm manual matching of authorized synthetic records only.</span></label>{evalError&&<p className="form-error" role="alert">{evalError}</p>}<button className="button primary" type="submit" disabled={evaluating||!confirm||!stats?.active}>{evaluating?'Evaluating…':'Run synthetic matching'}</button></form>
        {receipt&&<div className="intel-receipt"><h3>Matching completed</h3><p className="muted-copy">{assetTimestamp(receipt.range_start)} → {assetTimestamp(receipt.evaluated_at)}</p><div className="evaluation-stats">{[{label:'Eligible events',value:receipt.eligible_events},{label:'New matches',value:receipt.created_matches},{label:'Existing matches',value:receipt.existing_matches},{label:'Remaining',value:receipt.remaining_candidates}].map(x=><div key={x.label}><small>{x.label}</small><strong>{x.value}</strong></div>)}</div>{receipt.quota_reached&&<p className="warn-text">Match storage is full; no evidence was evicted.</p>}</div>}
      </section>}
      {editEntry&&manage&&<Editor key={editing} base={base} orgId={id} entry={editEntry} current={indicators.find(x=>x.fixture_type===editing)} onClose={()=>setEditing('')} onSaved={refresh}/>}
      <section className="panel detection-panel"><div className="panel-head"><div><h2>Indicator catalog</h2><p>Six fixed fictional categories · up to 10 revisions per category</p></div><Radar className="accent" size={20}/></div><div className="intel-catalog">{catalog.map(entry=>{const current=indicators.find(x=>x.fixture_type===entry.fixture_type);return <article className="intel-card" key={entry.fixture_type}><div className="row-between"><span className="pill">{label(entry.source_family)}</span>{current?<Status indicator={current}/>:<span className="pill">Not published</span>}</div><h3>{entry.title}</h3><small>{label(entry.event_type)} · {label(entry.severity)}</small>{current?<div className="intel-meta"><strong>{current.source_reference}</strong><small>{sourceLabel(current.source_kind)} · Revision {current.revision}/10</small><small>Expires {assetTimestamp(current.expires_at)}</small></div>:<p className="muted-copy">Publish a lab reference to enable matching.</p>}<div className="detection-actions">{manage&&(!current||current.revision<10)&&<button className="button secondary" onClick={()=>{setEditing(entry.fixture_type);setNotice('')}} aria-label={'Configure '+entry.title}>{current?'Revise':'Configure'}</button>}{current&&<button className="button secondary" onClick={()=>setHistory(entry.fixture_type)} aria-label={'History '+entry.title}><History size={14}/> History</button>}</div></article>})}</div></section>
      {history&&<IndicatorHistory key={history} base={base} orgId={id} kind={history} refreshKey={revision} onClose={()=>setHistory('')}/>}
      <section className="panel detection-panel"><div className="panel-head"><div><h2>Match explorer</h2><p>Review exactly matched events and their recorded indicator provenance.</p></div><Search className="accent" size={20}/></div><form className="event-filters intel-filters" onSubmit={e=>{e.preventDefault();setFilters({...draft});setOffset(0);setSelected('')}}>
        <label>Asset or reference<input aria-label="Intelligence match search" maxLength={120} value={draft.search} onChange={e=>field('search',e.target.value)} placeholder="Asset, title or reference"/></label><label>Source family<select aria-label="Match source family" value={draft.source_family} onChange={e=>field('source_family',e.target.value as Filters['source_family'])}><option value="">All sources</option><option value="endpoint">Endpoint</option><option value="network">Network</option></select></label><label>Severity<select aria-label="Match severity" value={draft.severity} onChange={e=>field('severity',e.target.value as Filters['severity'])}><option value="">All severities</option><option value="warning">Warning</option><option value="info">Info</option></select></label><label>Indicator<select aria-label="Match indicator" value={draft.fixture_type} onChange={e=>field('fixture_type',e.target.value)}><option value="">All indicators</option>{catalog.map(x=><option key={x.fixture_type} value={x.fixture_type}>{x.title}</option>)}</select></label><button className="button primary" type="submit"><Search size={14}/> Apply</button><button className="button secondary" type="button" onClick={()=>{setDraft(defaultFilters);setFilters(defaultFilters);setOffset(0);setSelected('')}}>Reset</button></form>
        {matches&&<>{matches.items.length?<ul className="endpoint-records intel-match-list">{matches.items.map(x=><li key={x.id}><div className="vuln-record"><div><strong>{x.title}</strong><small>{x.asset_name} · {x.source_reference} · Revision {x.indicator_revision}</small><small>{assetTimestamp(x.matched_at)}</small></div><div className="vuln-badges"><span className="pill">{label(x.source_family)}</span><span className={'pill '+(x.severity==='warning'?'event-warning':'')}>{label(x.severity)}</span></div><button className="button secondary" onClick={()=>setSelected(x.id)}>View evidence <ArrowRight size={14}/></button></div></li>)}</ul>:<div className="cc-empty">No matches found.</div>}<div className="pagination"><span className="tiny">{matches.items.length?'Showing '+(matches.offset+1)+'–'+(matches.offset+matches.items.length):'No records'}</span><button className="button secondary" disabled={!matches.offset} onClick={()=>{setOffset(Math.max(0,matches.offset-SIZE));setSelected('')}}>Previous</button><button className="button secondary" disabled={!matches.has_more||matches.offset+SIZE>1000} onClick={()=>{setOffset(matches.offset+SIZE);setSelected('')}}>Next</button></div></>}
      </section>
      {selected&&<Evidence base={base} orgId={id} id={selected} refreshKey={revision} onClose={()=>setSelected('')}/>}
    </>}
  </>
}
