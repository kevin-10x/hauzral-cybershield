import { useEffect,useState,type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { Activity,ArrowRight,CheckCircle2,Clock3,FlaskConical,History,LockKeyhole,Play,Plus,RefreshCw,Search,Shield,ShieldAlert,TriangleAlert,X } from 'lucide-react'
import { useAuth } from './auth'
import { errorMessage,type Organization } from './identityApi'
import { assetTimestamp } from './assetsApi'
import { eventLabel,eventTypes,type EventType,type Severity } from './eventsApi'
import { alertQuery,alertStateLabel,defaultFilters,defaultRule,priorityLabel,ruleCompatible,rulePayload,type Alert,type AlertDetail,type AlertFilters,type AlertSummary,type DetectionRule,type EvaluationResult,type Page,type Priority,type RuleHistory,type RuleInput } from './detectionsApi'

const PAGE_SIZE=25
function RuleDescription({rule}:{rule:RuleInput}) {
  return <span>{rule.event_type?eventLabel(rule.event_type):'Any test type'} · {rule.event_severity==='warning'?'Warning events':rule.event_severity==='info'?'Informational events':'Any event severity'} · ≥{rule.threshold} in {rule.window_minutes} min per asset</span>
}
function RuleForm({base,rule,onSaved,onClose}:{base:string;rule?:DetectionRule;onSaved:()=>void;onClose:()=>void}){
  const {request}=useAuth()
  const [draft,setDraft]=useState<RuleInput>(rule?rulePayload(rule):{...defaultRule})
  const [saving,setSaving]=useState(false),[error,setError]=useState('')
  const valid=ruleCompatible(draft)&&draft.name.trim().length>=2&&Number.isInteger(draft.threshold)&&draft.threshold>=1&&draft.threshold<=20
  async function save(e:FormEvent){
    e.preventDefault();if(!valid)return
    setSaving(true);setError('')
    try{
      const path=rule?base+'/detections/rules/'+rule.id:base+'/detections/rules'
      await request<DetectionRule>(path,{method:rule?'PATCH':'POST',body:{...rulePayload(draft),...(rule?{expected_version:rule.revision}:{})}})
      onSaved()
    }catch(e){setError(errorMessage(e))}finally{setSaving(false)}
  }
  return <section className="panel detection-panel"><div className="panel-head"><div><h2>{rule?'Revise detection rule':'Create detection rule'}</h2><p>{rule?'Current revision '+rule.revision+' · prior revisions remain immutable':'Only bounded synthetic-event predicates are supported'}</p></div><button type="button" className="icon-button" aria-label="Close rule form" onClick={onClose} disabled={saving}><X size={18}/></button></div>
    <form className="form-stack" onSubmit={save}>
      <label>Rule name<input aria-label="Rule name" required maxLength={100} minLength={2} value={draft.name} onChange={e=>setDraft({...draft,name:e.target.value})} placeholder="e.g. Repeated synthetic integrity failures"/></label>
      <div className="rule-field-grid">
        <label>Event type<select aria-label="Rule event type" value={draft.event_type??''} onChange={e=>{const event_type=(e.target.value||null) as EventType|null;const matchSeverity=event_type?.endsWith('_passed')?'info':'warning';setDraft({...draft,event_type,event_severity:event_type&&draft.event_severity&&draft.event_severity!==matchSeverity?null:draft.event_severity})}}><option value="">Any event type</option>{eventTypes.map(t=><option key={t} value={t}>{eventLabel(t)}</option>)}</select></label>
        <label>Event severity<select aria-label="Rule event severity" value={draft.event_severity??''} onChange={e=>setDraft({...draft,event_severity:(e.target.value||null) as Severity|null})}><option value="">Any severity</option><option value="info">Informational</option><option value="warning">Warning</option></select></label>
        <label>Minimum events<input aria-label="Minimum events" required type="number" min={1} max={20} value={Number.isNaN(draft.threshold)?'':draft.threshold} onChange={e=>setDraft({...draft,threshold:e.target.valueAsNumber})}/></label>
        <label>Time window<select aria-label="Rule time window" value={draft.window_minutes} onChange={e=>setDraft({...draft,window_minutes:Number(e.target.value) as RuleInput['window_minutes']})}><option value={5}>5 minutes</option><option value={15}>15 minutes</option><option value={60}>60 minutes</option></select></label>
        <label>Alert priority<select aria-label="Alert priority" value={draft.alert_severity} onChange={e=>setDraft({...draft,alert_severity:e.target.value as Priority})}><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option></select></label>
      </div>
      <label className="asset-attest"><input type="checkbox" checked={draft.enabled} onChange={e=>setDraft({...draft,enabled:e.target.checked})}/><span>Enabled for future evaluation runs</span></label>
      {!ruleCompatible(draft)&&<p className="form-error" role="alert">Choose a type or severity. If both are selected, they must be compatible.</p>}
      {error&&<p className="form-error" role="alert">{error}</p>}
      <div className="asset-form-actions"><button type="submit" className="button primary" disabled={!valid||saving}>{saving?'Saving…':rule?'Save rule revision':'Create rule'}</button><button type="button" className="button secondary" disabled={saving} onClick={onClose}>Cancel</button></div>
    </form>
  </section>
}
function RuleHistoryPanel({base,id,onClose}:{base:string;id:string;onClose:()=>void}){
  const {request}=useAuth()
  const [history,setHistory]=useState<RuleHistory|null>(null),[error,setError]=useState('')
  useEffect(()=>{let live=true;setHistory(null);setError('');void request<RuleHistory>(base+'/detections/rules/'+id+'/history').then(data=>{if(data.rule_id!==id||!base.endsWith('/'+data.organization_id))throw new Error('Unexpected rule history.');if(live)setHistory(data)}).catch(e=>{if(live)setError(errorMessage(e))});return()=>{live=false}},[base,id,request])
  return <section className="panel detection-panel"><div className="panel-head"><div><h2>Rule revision history</h2><p>Immutable configuration snapshots</p></div><button className="button secondary" onClick={onClose}>Close history</button></div>
    {error?<p role="alert" className="form-error">{error}</p>:!history?<p role="status" className="cc-empty">Loading revisions…</p>:<ul className="detection-rule-list">{history.revisions.map(rule=><li key={rule.revision}><div className="row-between"><strong>Revision {rule.revision} · {rule.name}</strong><span className={'pill '+(rule.enabled?'current':'')}>{rule.enabled?'Enabled':'Disabled'}</span></div><p><RuleDescription rule={rule}/></p><small>{priorityLabel(rule.alert_severity)} priority · {assetTimestamp(rule.created_at)}{rule.revision===history.current_version?' · Current':''}</small></li>)}</ul>}
  </section>
}
function AlertPanel({base,id,canTriage,onClose,onChanged,revision}:{base:string;id:string;canTriage:boolean;onClose:()=>void;onChanged:()=>void;revision:number}){
  const {request}=useAuth()
  const [detail,setDetail]=useState<AlertDetail|null>(null),[error,setError]=useState(''),[saving,setSaving]=useState(false)
  useEffect(()=>{let live=true;setDetail(null);setError('');void request<AlertDetail>(base+'/alerts/'+id).then(data=>{if(data.id!==id||!base.endsWith('/'+data.organization_id))throw new Error('Unexpected alert response.');if(live)setDetail(data)}).catch(e=>{if(live)setError(errorMessage(e))});return()=>{live=false}},[base,id,request,revision])
  async function transition(action:'acknowledge'|'resolve'){
    if(!detail||!canTriage)return
    setSaving(true);setError('')
    try{await request<Alert>(base+'/alerts/'+id+'/transition',{method:'POST',body:{action,expected_version:detail.version}});onChanged()}catch(e){setError(errorMessage(e))}finally{setSaving(false)}
  }
  return <section className="panel detection-panel alert-detail"><div className="panel-head"><div><h2>{detail?.rule_name??'Alert details'}</h2><p>{detail?detail.asset_name+' · Rule revision '+detail.rule_version:'Evidence-linked synthetic alert'}</p></div><button className="button secondary" onClick={onClose} disabled={saving}>Close alert</button></div>
    {error&&<p role="alert" className="form-error">{error}</p>}
    {detail?<><div className="alert-detail-meta"><span className={'pill alert-priority-'+detail.severity}>{priorityLabel(detail.severity)} priority</span><span className={'pill alert-state-'+detail.state}>{alertStateLabel(detail.state)}</span></div>
      <dl className="asset-facts"><div><dt>Matched events</dt><dd>{detail.matched_count} (minimum {detail.threshold})</dd></div><div><dt>Correlation window</dt><dd>{assetTimestamp(detail.bucket_start)} – {assetTimestamp(detail.bucket_end)}</dd></div><div><dt>Alert created</dt><dd>{assetTimestamp(detail.created_at)}</dd></div><div><dt>Alert ID</dt><dd>{detail.id}</dd></div>{detail.acknowledged_at&&<div><dt>Acknowledged</dt><dd>{assetTimestamp(detail.acknowledged_at)}</dd></div>}{detail.resolved_at&&<div><dt>Resolved</dt><dd>{assetTimestamp(detail.resolved_at)}</dd></div>}</dl>
      <div className="section-head"><h2>Threshold evidence</h2><span className="tiny">{detail.evidence.length} {detail.evidence.length===1?'record':'records'}</span></div>
      <ul className="detection-rule-list">{detail.evidence.map(e=><li key={e.event_id}><div className="row-between"><strong>{eventLabel(e.event_type)}</strong><span className={'pill '+(!e.retained?'endpoint-expired':'')}>{e.retained?'Source retained':'Source purged'}</span></div><small>{assetTimestamp(e.received_at)} · {e.severity}</small><details className="endpoint-record-details"><summary>Evidence identifiers</summary><dl className="asset-facts"><div><dt>Event ID</dt><dd>{e.event_id}</dd></div><div><dt>Agent ID</dt><dd>{e.agent_id}</dd></div></dl></details></li>)}</ul>
      <p className="muted-copy alert-evidence-note">These immutable threshold snapshots represent only synthetic lab tests. Retention may remove their original event rows.</p>
      {canTriage&&detail.state!=='resolved'&&<button className="button primary" disabled={saving} onClick={()=>void transition(detail.state==='open'?'acknowledge':'resolve')}>{detail.state==='open'?'Acknowledge alert':'Resolve alert'}</button>}
    </>:!error&&<p role="status" className="cc-empty">Loading alert…</p>}
  </section>
}
export default function ThreatDetection({organization}:{organization?:Organization}){
  const {request}=useAuth()
  const id=organization?.id,base=id?'/organizations/'+id:''
  const allowed=organization?.permissions.includes('detections:read')??false
  const manage=organization?.permissions.includes('detections:manage')??false
  const evaluate=organization?.permissions.includes('detections:evaluate')??false
  const triage=organization?.permissions.includes('alerts:triage')??false
  const [tab,setTab]=useState<'alerts'|'rules'>('alerts'),[summary,setSummary]=useState<AlertSummary|null>(null),[page,setPage]=useState<Page<Alert>|null>(null),[rules,setRules]=useState<DetectionRule[]>([])
  const [draft,setDraft]=useState<AlertFilters>({...defaultFilters}),[filters,setFilters]=useState<AlertFilters>({...defaultFilters}),[offset,setOffset]=useState(0),[revision,setRevision]=useState(0)
  const [busy,setBusy]=useState(false),[running,setRunning]=useState(false),[error,setError]=useState(''),[runError,setRunError]=useState(''),[result,setResult]=useState<EvaluationResult|null>(null)
  const [editing,setEditing]=useState<DetectionRule|'new'|null>(null),[historyId,setHistoryId]=useState(''),[alertId,setAlertId]=useState('')
  useEffect(()=>{
    let live=true
    setSummary(null);setPage(null);setRules([]);setError('')
    if(!base||!allowed){setBusy(false);return}
    setBusy(true)
    void Promise.all([request<AlertSummary>(base+'/alerts/summary'),request<Page<Alert>>(base+'/alerts?'+alertQuery(filters,PAGE_SIZE,offset)),request<Page<DetectionRule>>(base+'/detections/rules?limit=25')]).then(([stats,alerts,rulePage])=>{
      if(stats.organization_id!==id||alerts.items.some(a=>a.organization_id!==id)||rulePage.items.some(r=>r.organization_id!==id))throw new Error('Unexpected organization response.')
      if(live){setSummary(stats);setPage(alerts);setRules(rulePage.items)}
    }).catch(e=>{if(live)setError(errorMessage(e))}).finally(()=>{if(live)setBusy(false)})
    return()=>{live=false}
  },[base,id,allowed,filters,offset,revision,request])
  const refresh=()=>setRevision(v=>v+1)
  async function run(){
    if(!evaluate||running)return
    setRunning(true);setRunError('');setResult(null)
    try{const data=await request<EvaluationResult>(base+'/detections/evaluate',{method:'POST'});if(data.organization_id!==id)throw new Error('Unexpected evaluation response.');setResult(data);setTab('alerts');setOffset(0);refresh()}catch(e){setRunError(errorMessage(e))}finally{setRunning(false)}
  }
  function apply(e:FormEvent){e.preventDefault();setOffset(0);setAlertId('');setFilters({...draft})}
  return <>
    <section className="page-heading"><div><h1>Threat detection</h1><p>{organization?organization.name+' · Synthetic rule evaluation and alert review':'Organization detection workspace'}</p></div>{allowed&&<div className="cc-controls">{evaluate&&<button className="button primary" onClick={()=>void run()} disabled={running||busy}><Play size={16}/>{running?'Evaluating…':'Run evaluation'}</button>}<button className="button secondary" onClick={refresh} disabled={busy||running}><RefreshCw size={16} className={busy?'spin':''}/> Refresh</button></div>}</section>
    {!id?<section className="panel empty"><div className="empty-icon"><Shield size={30}/></div><h2>Choose an organization</h2><Link className="button primary" to="/identity">Manage organizations <ArrowRight size={15}/></Link></section>:!allowed?<section className="panel restricted-note"><LockKeyhole size={24}/><div><strong>Threat detection restricted</strong><p>Your role cannot read detection rules or alerts.</p></div></section>:<>
      <div className="cc-info"><FlaskConical size={19}/><span>Manual evaluation of retained synthetic events from the last 24 hours. Alerts are lab findings, not evidence of an actual compromise.</span></div>
      {summary&&<><div className="section-head"><h2>Alert overview</h2><span className="tiny">{summary.total} of {summary.alert_limit} retained alerts</span></div><div className="metrics cc-metrics detection-metrics">
        <section className="metric"><div className="metric-icon"><ShieldAlert size={20}/></div><span className="metric-label">Open alerts</span><strong className="cc-number">{summary.open}</strong><small>Awaiting acknowledgement</small></section>
        <section className="metric"><div className="metric-icon"><Clock3 size={20}/></div><span className="metric-label">Acknowledged</span><strong className="cc-number">{summary.acknowledged}</strong><small>Awaiting resolution</small></section>
        <section className="metric"><div className="metric-icon"><TriangleAlert size={20}/></div><span className="metric-label">High priority unresolved</span><strong className="cc-number warn-text">{summary.high_unresolved}</strong><small>Synthetic only</small></section>
        <section className="metric"><div className="metric-icon"><CheckCircle2 size={20}/></div><span className="metric-label">Resolved</span><strong className="cc-number">{summary.resolved}</strong><small>{summary.enabled_rules} enabled rules</small></section></div></>}
      {result&&<section className="panel detection-panel evaluation-receipt" role="status"><div className="panel-head"><div><h2>Evaluation completed</h2><p>{assetTimestamp(result.evaluated_at)} · {result.enabled_rules} enabled {result.enabled_rules===1?'rule':'rules'}</p></div><CheckCircle2 size={22} className="accent"/></div><div className="evaluation-stats"><div><small>Events examined</small><strong>{result.scanned_events}</strong></div><div><small>Matched windows</small><strong>{result.matched_windows}</strong></div><div><small>New alerts</small><strong>{result.created_alerts}</strong></div><div><small>Already recorded</small><strong>{result.existing_alerts}</strong></div></div>{result.more_pending&&<p className="warn-text">{result.quota_reached?'Alert capacity reached. Remaining matches were not saved.':'More qualifying windows remain; run again while events are within the 24-hour range.'}</p>}{result.quota_reached&&!result.more_pending&&<p className="warn-text">Alert storage capacity reached.</p>}</section>}
      {runError&&<p role="alert" className="form-error">{runError}</p>}{error&&<div className="panel cc-empty"><p role="alert" className="form-error">{error}</p><button className="button secondary" onClick={refresh}>Retry</button></div>}
      <nav aria-label="Detection views" className="detection-tabs"><button className={'button '+(tab==='alerts'?'primary':'secondary')} onClick={()=>setTab('alerts')}>Alerts</button><button className={'button '+(tab==='rules'?'primary':'secondary')} onClick={()=>setTab('rules')}>Rules {rules.length?('('+rules.length+')'):''}</button></nav>
      {busy&&<p className="cc-empty" role="status">Loading detection records…</p>}
      {tab==='rules'?<>
        {editing&&<RuleForm key={editing==='new'?'new':editing.id+editing.revision} base={base} rule={editing==='new'?undefined:editing} onClose={()=>setEditing(null)} onSaved={()=>{setEditing(null);setHistoryId('');refresh()}}/>}
        {historyId&&<RuleHistoryPanel base={base} id={historyId} onClose={()=>setHistoryId('')}/>}
        <section className="panel detection-panel"><div className="panel-head"><div><h2>Detection rules</h2><p>{rules.length} of 25 rules · each revision is retained</p></div>{manage&&!editing&&<button className="button primary" onClick={()=>{setEditing('new');setHistoryId('')}} disabled={rules.length>=25}><Plus size={16}/> New rule</button>}</div>
          {!busy&&!rules.length?<p className="cc-empty">No detection rules yet. Create a rule to evaluate synthetic events.</p>:<ul className="detection-rule-list">{rules.map(rule=><li key={rule.id}><div className="detection-rule-header"><div><strong>{rule.name}</strong><small>Revision {rule.revision} · {priorityLabel(rule.alert_severity)} alert priority</small></div><span className={'pill '+(rule.enabled?'current':'')}>{rule.enabled?'Enabled':'Disabled'}</span></div><p><RuleDescription rule={rule}/></p><div className="detection-actions">{manage&&rule.revision<20&&<button className="button secondary" onClick={()=>{setEditing(rule);setHistoryId('')}}>Edit rule</button>}<button className="button secondary" onClick={()=>{setHistoryId(rule.id);setEditing(null)}}><History size={15}/> History</button></div></li>)}</ul>}
        </section>
      </>:<>
        {alertId&&<AlertPanel base={base} id={alertId} canTriage={triage} revision={revision} onClose={()=>setAlertId('')} onChanged={refresh}/>}
        <section className="panel detection-panel"><div className="panel-head"><div><h2>Alert explorer</h2><p>Review rule matches, evidence and workflow status.</p></div><ShieldAlert size={22} className="accent"/></div>
          <form className="alert-filters event-filters" onSubmit={apply}><label className="event-search">Asset or rule<input aria-label="Asset or rule" value={draft.search} onChange={e=>setDraft({...draft,search:e.target.value})} placeholder="Search asset or rule" maxLength={120}/></label><label>Status<select aria-label="Alert status" value={draft.state} onChange={e=>setDraft({...draft,state:e.target.value as AlertFilters['state']})}><option value="">All statuses</option><option value="open">Open</option><option value="acknowledged">Acknowledged</option><option value="resolved">Resolved</option></select></label><label>Priority<select aria-label="Alert severity filter" value={draft.severity} onChange={e=>setDraft({...draft,severity:e.target.value as AlertFilters['severity']})}><option value="">All priorities</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option></select></label><button type="submit" className="button primary"><Search size={15}/> Apply</button><button type="button" className="button secondary" onClick={()=>{setDraft({...defaultFilters});setFilters({...defaultFilters});setAlertId('');setOffset(0)}}>Reset</button></form>
          {page&&<>{page.items.length?<ul className="detection-rule-list">{page.items.map(alert=><li key={alert.id}><div className="alert-record"><div className="event-icon"><ShieldAlert size={17}/></div><div className="alert-title"><strong>{alert.rule_name}</strong><small>{alert.asset_name} · Version {alert.rule_version} · {alert.matched_count} {alert.matched_count===1?'match':'matches'}</small><small>{assetTimestamp(alert.created_at)}</small></div><div className="alert-tags"><span className={'pill alert-priority-'+alert.severity}>{priorityLabel(alert.severity)}</span><span className={'pill alert-state-'+alert.state}>{alertStateLabel(alert.state)}</span></div><button className="button secondary" onClick={()=>setAlertId(alert.id)}>View alert <ArrowRight size={14}/></button></div></li>)}</ul>:<div className="cc-empty"><p>No alerts match these filters.</p><button className="button secondary" onClick={()=>setTab('rules')}>Review detection rules</button></div>}<div className="pagination"><span className="tiny">{page.items.length?'Showing '+(page.offset+1)+'–'+(page.offset+page.items.length):'No results'}</span><button className="button secondary" disabled={page.offset===0} onClick={()=>{setAlertId('');setOffset(Math.max(0,page.offset-PAGE_SIZE))}}>Previous</button><button className="button secondary" disabled={!page.has_more} onClick={()=>{setAlertId('');setOffset(page.offset+PAGE_SIZE)}}>Next</button></div></>}
        </section>
      </>}
    </>}
  </>
}
