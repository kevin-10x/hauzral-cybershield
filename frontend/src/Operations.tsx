import {ContentReview,FileReview} from './ContentReview'
import {inspectPod} from './pod'
import {useEffect,useState} from 'react'
import {useAuth} from './auth'
import './operations.css'

type Entry={record_id:string,version:number,action:string,actor_id:string,at:string,actions:string[],data:Record<string,unknown>&{kind:string,state:string,source?:string,assignee?:string}}
type Board={payment_review?:{reference:string,state:string,gateway:string,updated:string}[],plan:string,gateway:string,prices:Record<string,number>,metrics:Record<string,number>,protected:boolean,role:string,controls:Record<string,number>,organization_id:string,writable:boolean,members:Record<string,string>,evidence:Record<string,unknown>,records:Entry[]}
export function details(data:Record<string,unknown>){
 return Object.entries(data).map(([k,v])=><div key={k}><dt>{k.replaceAll('_',' ')}</dt><dd>{typeof v==='object'&&v!==null?<dl>{details(v as Record<string,unknown>)}</dl>:String(v)}</dd></div>)
}
export default function Operations({org,title}:{org?:string,title:string}){
 const {request}=useAuth()
 const content=title==='Email & file security'
 const soc=title==='SOC Command Center'
 const reports=title==='Reports & compliance'
 const [flags,updateFlags]=useState<Record<string,boolean>>({})
 const [importStatus,report]=useState('')
 const base='/organizations/'+org+'/operations'
 const [filter,search]=useState("");const [queue,choose]=useState("all")
 const [board,set]=useState<Board>()
 const [error,fail]=useState('')
 const [busy,lock]=useState(false)
 const [history,show]=useState<Entry[]>([])
 async function load(){
  const data=await request<Board>(base)
  if(data.organization_id!==org)throw Error('Workspace mismatch')
  set(data);show([])
 }
 async function run(fn:()=>Promise<void>){
  lock(true);fail('')
  try{await fn()}catch(e){fail(e instanceof Error?e.message:'Request failed')}finally{lock(false)}
 }
 useEffect(()=>{if(org)void run(load)},[org])
 function act(action:string,r?:Entry,choice='',extra={}){
  if(action==='close_unverified'){
    const ref=window.prompt("Check the provider first. Type the exact reference to close without granting access. This cannot reverse a payment.")
    if(!ref)return
    choice=ref
  }
  if(!window.confirm('Confirm '+action.replaceAll('_',' ')+' in this synthetic workspace? '+choice))return
  const factor=board?.protected||action==="enforce_mfa"?window.prompt("Enter a fresh six-digit MFA code"):""
  if(factor===null)return
  void run(async()=>{await request(base,{method:'POST',body:{action,choice,factor,confirm:true,record_id:r?.record_id,version:r?.version??0,...extra}});await load()})
 }
 if(!org)return <p>Select an organization.</p>
 return <section className="ops"><header className="page-heading"><div><div className="eyebrow">SYNTHETIC LAB / HUMAN REVIEW</div><h1>{title}</h1><p>Simulated decisions only. No device commands or live payments.</p></div><button disabled={busy} onClick={()=>run(load)}>Refresh</button></header>
 {error&&<p role="alert">{error}</p>}
 {board&&<fieldset disabled={busy}>
 {content&&board.writable&&<ContentReview submit={(action,extra)=>act(action,undefined,'',extra)}/>}
 {(soc||reports)&&['owner','admin'].includes(board.role)&&board.plan!=='free'&&<button onClick={()=>run(async()=>{
 const result=await request<{organization_id:string}>(base+'/exports/timeline')
 if(result.organization_id!==org)throw Error('Workspace mismatch')
 const anchor=document.createElement('a')
 anchor.href=URL.createObjectURL(new Blob([JSON.stringify(result)],{type:'application/json'}))
 anchor.download='timeline.json';anchor.click();setTimeout(()=>URL.revokeObjectURL(anchor.href),1000)
 })}>Export {board.plan} incident timeline</button>}
 {title==='AI analyst'&&<p>Local rules use only the evidence category and synthetic priority. Score compares severity and related cases against nine synthetic examples. A second analyst must verify the review.</p>}
 {!content&&!board.records.some(r=>r.data.kind==='incident')&&<p>No cases yet. Open an incident from retained evidence in the SOC Command Center.</p>}
 {soc&&board.role==='owner'&&<details className="panel"><summary>Subscription · {board.plan} · {board.gateway}</summary>
 <p>Illustrative KES pricing for 30 days. No automatic renewal. Cancellation ends lab access immediately. Sandbox uses only the provider test number.</p>
 {!!board.payment_review?.length&&<div role="status">
 <h3>Checkouts awaiting reconciliation</h3>
 {board.payment_review.map(item=><p key={item.reference}>{item.reference} · {item.gateway} · {item.state} · {new Date(item.updated).toLocaleString()}</p>)}
 <p>Review the billing queue before retrying. A provider request must be reconciled in its original sandbox.</p>
 <button type="button" onClick={()=>{search('');choose('billing')}}>Show billing queue</button>
 </div>}
 {board.writable&&!board.payment_review?.length&&Object.entries(board.prices).map(([plan,price])=><button key={plan} onClick={()=>act('subscribe',undefined,plan)}>{plan} · KES {price}</button>)}</details>}
 <section className="panel"><div className="eyebrow">Workspace activity · current snapshot</div><div className="statsOps">{Object.entries(board.metrics).map(([k,v])=><div key={k}><strong>{v}</strong> {k.replaceAll('_',' ')}</div>)}</div>
 <input type="search" aria-label="Filter activity" value={filter} onChange={e=>search(e.target.value)} placeholder="Filter by ID, status, action…"/>
 <select aria-label="Queue" value={queue} onChange={e=>choose(e.target.value)}>{(content?['all','file','email']:['all','open','resolved','pending approval','posture','billing']).map(q=><option key={q}>{q}</option>)}</select></section>
 {soc&&board.writable&&<details className="panel"><summary>Cloud and container assessment</summary>
 <p>Declare synthetic configuration risks. Unchecked means absent.</p>
 <label>Review synthetic Kubernetes Pod JSON locally
 <input type="file" accept=".json" onChange={async e=>{
    const file=e.target.files?.[0]
    e.target.value=''
    if(!file)return
    try{
      if(file.size>65536)throw Error()
      updateFlags({...flags,...inspectPod(await file.text())})
      report('Four container flags updated. Root user includes unknown UID without a non-root requirement. Review both cloud flags separately.')
    }catch{report('Import rejected. Use a v1 Pod JSON file up to 64 KiB. Previous selections are unchanged.')}
 }}/></label><p role="status">{importStatus}</p>
 <form onSubmit={e=>{e.preventDefault();const inputs=e.currentTarget.querySelectorAll('input');act('assess',undefined,'',{posture:Object.fromEntries(Array.from(inputs,x=>[x.name,x.checked]))})}}>
 {['public_storage','wildcard_admin','privileged','root_user','mutable_image','host_network'].map(k=><div key={k}><label><input name={k} checked={!!flags[k]} onChange={e=>updateFlags({...flags,[k]:e.target.checked})} type="checkbox"/>{k.replaceAll('_',' ')}</label></div>)}<button>Assess configuration</button></form></details>}
 {soc&&<section className="panel">Zero Trust · {board.protected?"Fresh MFA required per write":"Session authentication"} {board.writable&&board.role==="owner"&&!board.protected&&<button onClick={()=>act("enforce_mfa")}>Permanently require MFA for operations writes</button>}</section>}
 {!content&&<section className="panel"><h3>Incident governance · RS.AN-03</h3><dl>{details(board.controls)}</dl><a className="inline-link" download="review.json" href={"data:application/json;charset=utf-8,"+encodeURIComponent(JSON.stringify({organization:org,controls:board.controls,evidence:board.records.filter(r=>r.data.kind==="incident")},null,2))}>Export review evidence</a></section>}
 {(soc||title==="Incidents")&&board.writable&&<details className="panel"><summary>Open incident · review evidence ({Object.keys(board.evidence).length})</summary>
 <p>Generate a synthetic match, finding or alert first. Only retained references can be selected.</p>
 {Object.entries(board.evidence).map(([id,data])=><article key={id}><strong>{id}</strong><dl>{details(data as Record<string,unknown>)}</dl><button disabled={board.records.some(r=>r.data.source===id)} onClick={()=>act('open',undefined,id)}>Open case</button></article>)}</details>}
 {board.records.filter(r=>(content?["email","file"].includes(r.data.kind):soc||r.data.kind==="incident")&&(queue==="all"||queue===r.data.state||queue===r.data.kind||(queue==="pending approval"&&(r.data.playbook as {status:string}|undefined)?.status==="pending"))&&JSON.stringify(r).toLowerCase().includes(filter.toLowerCase())).map(r=><article className="panel" key={r.record_id}><div className="eyebrow">{r.data.kind} · {r.data.state} · v{r.version}</div>
 <h3>{r.data.source??r.record_id}</h3><small>{new Date(r.at).toLocaleString()} · {board.members[r.data.assignee??'']}</small>
 {['dispatching','uncertain'].includes(r.data.state)&&<p role="alert">Checkout unverified. Do not repeat the payment. Check the provider and refresh after five minutes to close manually if appropriate.</p>}
 <dl>{details(r.data)}</dl>
 {r.actions.map(a=>a==='compare_file'?<FileReview key={a} compare submit={digest=>act(a,r,'',{digest})}/>:a==='assign'?<select key={a} aria-label="Assign case" value="" onChange={e=>act(a,r,e.target.value)}><option value="">Assign to…</option>{Object.entries(board.members).map(([id,n])=><option key={id} value={id}>{n}</option>)}</select>:<button key={a} onClick={()=>act(a,r)}>{a.replaceAll('_',' ')}</button>)}
 <button onClick={()=>run(async()=>show(await request<Entry[]>(base+'/'+r.record_id)))}>History</button>
 {history[0]?.record_id===r.record_id&&history.map(h=><details key={h.version}><summary>v{h.version} · {h.action} · {new Date(h.at).toLocaleString()} · {h.actor_id}</summary><dl>{details(h.data)}</dl></details>)}</article>)}
 </fieldset>}</section>
}
