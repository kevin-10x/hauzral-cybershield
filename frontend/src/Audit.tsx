import { useEffect, useState } from 'react'
import { LockKeyhole, RefreshCw } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useAuth } from './auth'
import { errorMessage, type Organization } from './identityApi'
import { EventList, WindowPicker } from './Overview'
import { windowQuery, type AuditPage, type OrgSettings, type WindowSelection } from './workspaceApi'
const PAGE_SIZE=25

export default function Audit({organization}: {organization?:Organization}) {
  const {request}=useAuth()
  const [range,setRange]=useState<WindowSelection>('default'),[offset,setOffset]=useState(0),[revision,setRevision]=useState(0)
  const [page,setPage]=useState<AuditPage|null>(null),[timezone,setTimezone]=useState('UTC'),[error,setError]=useState(''),[loading,setLoading]=useState(false)
  const id=organization?.id, allowed=organization?.permissions.includes('audit:read')
  useEffect(()=>{
    let active=true
    setPage(null);setError('')
    if(!id||!allowed){setLoading(false);return}
    setLoading(true)
    const base='/organizations/'+id, query=windowQuery(range)
    void Promise.all([request<AuditPage>(base+'/audit-events?limit='+PAGE_SIZE+'&offset='+offset+(query?'&'+query:'')),request<OrgSettings>(base+'/settings')]).then(([result,settings])=>{
      if(settings.organization_id!==id)throw new Error('Unexpected organization response.')
      if(active){setPage(result);setTimezone(settings.timezone)}
    }).catch(e=>{if(active)setError(errorMessage(e))}).finally(()=>{if(active)setLoading(false)})
    return ()=>{active=false}
  },[id,allowed,offset,range,revision,request])
  return <><section className="page-heading cc-heading"><div><h1>Audit activity</h1><p>{organization?.name||'Organization audit trail'}</p></div>{allowed&&<div className="cc-controls"><WindowPicker value={range} onChange={v=>{setRange(v);setOffset(0)}}/><button className="button secondary" disabled={loading} onClick={()=>{setOffset(0);setRevision(v=>v+1)}}><RefreshCw size={16}/> Refresh</button></div>}</section>
    {!id?<section className="panel empty"><h2>No organization selected</h2><Link className="button primary" to="/identity">Manage organizations</Link></section>:!allowed?<section className="panel empty"><LockKeyhole size={30}/><h2>Audit activity restricted</h2><p>Your role does not have permission to view organization audit events.</p></section>:<section className="panel"><div className="panel-head"><div><h2>Organization event history</h2><p>Identity and configuration events · {timezone}</p></div></div>
    {loading&&<p role="status" className="cc-empty muted-copy">Loading audit events…</p>}
    {error&&<p className="form-error" role="alert">{error}</p>}
    {page&&<><EventList events={page.items} timezone={timezone}/><div className="pagination"><span className="tiny">{page.items.length? (page.offset+1)+'–'+(page.offset+page.items.length)+' events':'No events on this page'}</span><button className="button secondary" disabled={offset===0} onClick={()=>setOffset(v=>Math.max(0,v-PAGE_SIZE))}>Previous</button><button className="button secondary" disabled={!page.has_more||offset+PAGE_SIZE>10000} onClick={()=>setOffset(v=>v+PAGE_SIZE)}>Next</button></div></>}
    </section>}</>
}
