import Operations from './Operations'
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { Link, NavLink, Route, Routes, useLocation } from 'react-router-dom'
import {
  Activity, ArrowRight, Bell, BrainCircuit, Check, ChevronDown, ChevronRight,
  CircleHelp, FileText, Globe, LayoutDashboard, ListChecks, LockKeyhole,
  Menu, Monitor, Network, Radar, ScanLine, Settings2, Shield, ShieldCheck, LogOut,
  Siren, Users, X
} from 'lucide-react'
import { getSystemStatus, type SystemStatus } from './api'
import { AuthProvider, useAuth } from './auth'
import { errorMessage, type Organization } from './identityApi'
import Login from './Login'
import Identity from './Identity'
import Overview from './Overview'
import WorkspaceSettings from './WorkspaceSettings'
import Audit from './Audit'
import Assets from './Assets'
import Endpoints from './Endpoints'
import SecurityEvents from './SecurityEvents'
import ThreatDetection from './ThreatDetection'
import NetworkSecurity from './NetworkSecurity'
import VulnerabilityManagement from './VulnerabilityManagement'
import ThreatIntelligence from './ThreatIntelligence'
import { resolvedTheme, type MemberPreferences } from './workspaceApi'

const groups = [
  { name: 'WORKSPACE', links: [
    { path: '/', label: 'Overview', icon: LayoutDashboard, phase: 3, description: 'Organization identity posture and security telemetry readiness.' },
    { path: '/assets', label: 'Assets & endpoints', icon: Monitor, phase: 4, description: 'Manage declared assets and documented authorization.' },
    { path: '/endpoints', label: 'Endpoint agents', icon: Activity, phase: 5, description: 'Manage local lab agent enrollment and measured heartbeats.' },
    { path: '/network', label: 'Network security', icon: Network, phase: 8, description: 'Manage authorized network sources and review synthetic fixture telemetry.' },
  ]},
  { name: 'SECURITY OPERATIONS', links: [
    { path: '/events', label: 'Security events', icon: Activity, phase: 6, description: 'Search and manage authenticated synthetic lab events.' },
    { path: '/threats', label: 'Threat detection', icon: Shield, phase: 7, description: 'Manage versioned synthetic rules, run correlation and triage alerts.' },
    { path: '/vulnerabilities', label: 'Vulnerabilities', icon: ScanLine, phase: 9, description: 'Review authorized synthetic findings and track remediation.' },
    { path: '/threat-intelligence', label: 'Threat intelligence', icon: Radar, phase: 10, description: 'Curate invented indicators and review authorized synthetic event matches.' },
    { path: '/soc', label: 'SOC Command Center', icon: Radar, phase: 19, description: 'Operations queue and decisions.' },
    { path: '/incidents', label: 'Incidents', icon: Siren, phase: 11, description: 'Investigate, assign and resolve security incidents.' },
    { path: '/intelligence', label: 'AI analyst', icon: BrainCircuit, phase: 12, description: 'Evidence-based incident analysis and defensive recommendations.' },
    { path: '/content', label: 'Email & file security', icon: ShieldCheck, phase: 14, description: 'Review synthetic message metadata and compare file digests.' },
    { path: '/reports', label: 'Reports & compliance', icon: FileText, phase: 16, description: 'Generate risk reports and review compliance evidence.' },
  ]},
  { name: 'MANAGEMENT', links: [
    { path: '/identity', label: 'Identity & access', icon: Users, phase: 2, description: 'Organization memberships, secure authentication and role permissions.' },
    { path: '/audit', label: 'Audit activity', icon: FileText, phase: 3, description: 'Organization identity and configuration history.' },
    { path: '/settings', label: 'Platform settings', icon: Settings2, phase: 3, description: 'Manage organization configuration and personal preferences.' },
    { path: '/roadmap', label: 'Development roadmap', icon: ListChecks, phase: 1, description: 'Track CyberShield implementation milestones.' },
  ]}
]

const phases = [
  ['Project foundation','FastAPI, React, PostgreSQL, CI','Built'],
  ['Identity and access','Organizations, permissions, sessions and MFA','Built'],
  ['Command Center','Workspace overview and settings','Built'],
  ['Asset management','Inventory and recorded authorization','Built'],
  ['Endpoint agents','Loopback enrollment, heartbeat and telemetry','Lab'],
  ['Event pipeline','Ingestion, storage and bounded network retry queue','Lab'],
  ['Detection engine','Correlation rules and triage','Lab'],
  ['Network monitoring','Offline Suricata EVE and Zeek JSON imports','Lab'],
  ['Vulnerability management','Synthetic assessments and remediation history','Lab'],
  ['Threat intelligence','Reviewed JSON feed and authorized matching','Lab'],
  ['Incident management','Case assignment, evidence and audit history','Lab'],
  ['AI intelligence','Local summaries and synthetic nearest-neighbor scores','Lab'],
  ['Response orchestration','Approval and reversible simulation','Lab'],
  ['Email and file security','Metadata review and SHA-256 baselines','Lab'],
  ['Desktop application','Tauri console for the local TLS endpoint','Validation'],
  ['Compliance and reports','Control reviews and evidence export','Lab'],
  ['Commercial platform','Subscription simulation and sandbox adapter','Sandbox'],
  ['Security hardening','Isolation and resilience tests. External assessment pending','Partial'],
  ['Production deployment','TLS configuration and recovery checks. No rollout','Prepared'],
  ['Commercial launch','Customer pilots and go-live approval pending','Pending']
]
function Brand() {
  return <div className="brand"><div className="brand-icon"><ShieldCheck size={25}/></div><div><strong>CYBER<span>SHIELD</span></strong><small>HAUZRAL TECHNOLOGIES</small></div></div>
}

function Dot({ tone = 'muted' }: { tone?: 'good' | 'warn' | 'bad' | 'muted' }) {
  return <span className={'dot ' + tone} aria-hidden="true"/>
}

function App() { return <AuthProvider><AuthenticatedApp/></AuthProvider> }
function AuthenticatedApp() {
  const {user,loading}=useAuth()
  if(loading) return <div className="auth-loading"><ShieldCheck size={38}/><p>Loading CyberShield…</p></div>
  return user ? <Dashboard key={user.id}/> : <Login/>
}
function Dashboard() {
  const {user,request,logout}=useAuth()
  const [organizations,setOrganizations]=useState<Organization[]>([])
  const [organizationId,setOrganizationId]=useState('')
  const [organizationLoading,setOrganizationLoading]=useState(true)
  const [organizationError,setOrganizationError]=useState('')
  const [logoutError,setLogoutError]=useState('')
  const [loggingOut,setLoggingOut]=useState(false)
  const selected=organizations.find(org=>org.id===organizationId)
  const [preferences,setPreferences]=useState<MemberPreferences|null>(null)
  const [preferencesError,setPreferencesError]=useState<{id:string;message:string}|null>(null)
  const [preferencesRevision,setPreferencesRevision]=useState(0)
  const [systemDark,setSystemDark]=useState(()=>window.matchMedia('(prefers-color-scheme: dark)').matches)
  const currentPreferences=preferences?.organization_id===selected?.id&&preferences?.user_id===user?.id?preferences:null
  const selectedId=selected?.id
  const selectedRef=useRef(selectedId)
  useLayoutEffect(()=>{selectedRef.current=selectedId},[selectedId])
  useEffect(()=>{
    let active=true
    setPreferences(null);setPreferencesError(null)
    if(!selectedId)return
    void request<MemberPreferences>('/organizations/'+selectedId+'/preferences/me').then(data=>{
      if(data.organization_id!==selectedId||data.user_id!==user?.id)throw new Error('Unexpected preferences response.')
      if(active)setPreferences(data)
    }).catch(e=>{if(active)setPreferencesError({id:selectedId,message:errorMessage(e)})})
    return ()=>{active=false}
  },[selectedId,preferencesRevision,request,user?.id])
  useEffect(()=>{
    const media=window.matchMedia('(prefers-color-scheme: dark)')
    const update=()=>setSystemDark(media.matches)
    media.addEventListener('change',update);update()
    return ()=>media.removeEventListener('change',update)
  },[])
  const reloadOrganizations=useCallback(async()=>{
    setOrganizationLoading(true);setOrganizationError('')
    try { const list=await request<Organization[]>('/organizations');setOrganizations(list);setOrganizationId(current=>list.some(o=>o.id===current)?current:list[0]?.id||'') }
    catch(e){setOrganizations([]);setOrganizationId('');setOrganizationError(errorMessage(e))}
    finally{setOrganizationLoading(false)}
  },[request])
  useEffect(()=>{void reloadOrganizations()},[reloadOrganizations])

  const [system, setSystem] = useState<SystemStatus | null>(null)
  const [loading, setLoading] = useState(false)
  const [navOpen, setNavOpen] = useState(false)
  const [workspaceOpen, setWorkspaceOpen] = useState(false)
  const [noticeOpen, setNoticeOpen] = useState(false)
  const requestCounter = useRef(0)
  const location = useLocation()
  const active = groups.flatMap(group => group.links).find(item => item.path === location.pathname)

  const refresh = useCallback(async () => {
    const request = ++requestCounter.current
    setLoading(true)
    const result = await getSystemStatus()
    if (request === requestCounter.current) {
      setSystem(result)
      setLoading(false)
    }
  }, [])
  useEffect(() => { void refresh(); const timer = setInterval(refresh, 60000); return () => clearInterval(timer) }, [refresh])
  useLayoutEffect(() => { setNavOpen(false); setNoticeOpen(false); setWorkspaceOpen(false) }, [location.pathname])

  return <div className="app-shell" data-theme={resolvedTheme(currentPreferences?.theme??'dark',systemDark)}>
    {navOpen && <button className="scrim" aria-label="Close navigation" onClick={() => setNavOpen(false)} />}
    <aside className={'sidebar ' + (navOpen ? 'open' : '')}>
      <Brand />
      <button className="workspace" onClick={() => setWorkspaceOpen(!workspaceOpen)} aria-expanded={workspaceOpen}>
        <div className="workspace-icon"><Globe size={17}/></div>
        <div><strong>{selected?.name || "No organization"}</strong><small>{selected?.role || "Personal account"}</small></div>
        <ChevronDown size={14} className={workspaceOpen ? 'rotate' : ''}/>
      </button>
      {workspaceOpen && <div className="workspace-pop">{organizations.map(org=><button className="workspace-choice" key={org.id} onClick={()=>{setOrganizationId(org.id);setWorkspaceOpen(false)}}>{org.name}{org.id===organizationId&&<Check size={14}/>}</button>)}<Link to="/identity" className="inline-link" onClick={()=>setWorkspaceOpen(false)}>Manage organizations <ArrowRight size={13}/></Link></div>}
      <nav aria-label="Main navigation">
        {groups.map(group => <div className="nav-group" key={group.name}>
          <div className="nav-label">{group.name}</div>
          {group.links.map(item => <NavLink key={item.path} to={item.path} end={item.path === '/'} className={({isActive}) => 'nav-link' + (isActive ? ' active' : '')}><item.icon size={17}/><span>{item.label}</span>{item.phase > 20 && <LockKeyhole className="nav-lock" size={12}/>}</NavLink>)}
        </div>)}
      </nav>
      <div className="sidebar-foot"><div className="mini-avatar">{user?.full_name.slice(0,1).toUpperCase()}</div><div className="sidebar-profile"><strong>{user?.full_name}</strong><small>{user?.email}</small></div><button className="icon-button" title="Sign out" aria-label="Sign out" disabled={loggingOut} onClick={()=>{setLogoutError('');setLoggingOut(true);void logout().catch(e=>setLogoutError(errorMessage(e))).finally(()=>setLoggingOut(false))}}><LogOut size={17}/></button></div>{logoutError&&<div className="form-error" role="alert">{logoutError}</div>}
    </aside>
    <div className="main-shell">
      <header className="topbar">
        <div className="breadcrumb"><button className="icon-button mobile-menu" aria-label="Open menu" onClick={() => setNavOpen(!navOpen)}><Menu size={21}/></button><ShieldCheck className="crumb-icon" size={18}/><span>Command Center</span><ChevronRight size={14}/><strong>{active?.label || 'Page'}</strong></div>
        <div className="topbar-right">
          <div className="top-status"><Dot tone={system?.api === 'online' ? 'good' : system ? 'bad' : 'muted'}/>{system?.api === 'online' ? 'API online' : system ? 'API offline' : 'Checking API'}</div>
          <div className="notice-wrap"><button className="icon-button" title="Platform notice" aria-label="Platform notifications" aria-expanded={noticeOpen} onClick={() => setNoticeOpen(!noticeOpen)}><Bell size={19}/></button>
          {noticeOpen && <div className="notice-panel"><div className="row-between"><strong>Platform notice</strong><button className="icon-button" aria-label="Close notice" onClick={() => setNoticeOpen(false)}><X size={15}/></button></div><p>{currentPreferences ? 'In-app notifications preference: '+(currentPreferences.in_app_notifications?'enabled. ':'disabled. '):''}Notification delivery and live threat monitoring are not connected.</p><Link to="/settings" className="inline-link">Manage preferences <ArrowRight size={13}/></Link></div>}</div>
          <Link to="/roadmap" className="icon-button help" title="Development roadmap" aria-label="Development roadmap"><CircleHelp size={19}/></Link>
        </div>
      </header>
      <main className="content">
        <Routes>
          <Route path="/" element={<Overview key={selectedId??"none"} organization={selected} organizationLoading={organizationLoading} organizationError={organizationError} system={system} loading={loading} refresh={refresh}/>} />
          <Route path="/roadmap" element={<Roadmap/>}/>
          <Route path="/identity" element={<Identity organizations={organizations} selected={selected} select={setOrganizationId} reload={reloadOrganizations} loading={organizationLoading} organizationError={organizationError}/>}/>
          <Route path="/settings" element={<WorkspaceSettings key={selectedId??"none"} organization={selected} preferences={currentPreferences} preferencesError={preferencesError?.id===selectedId?preferencesError?.message||'':''} onPreferences={data=>{if(data.organization_id===selectedRef.current&&data.user_id===user?.id)setPreferences(data)}} reloadPreferences={()=>setPreferencesRevision(v=>v+1)}/>}/>
          <Route path="/threat-intelligence" element={<ThreatIntelligence key={selectedId??"none"} organization={selected}/>}/>
          <Route path="/vulnerabilities" element={<VulnerabilityManagement key={selectedId??"none"} organization={selected}/>}/>
          <Route path="/network" element={<NetworkSecurity key={selectedId??"none"} organization={selected}/>}/>
          <Route path="/threats" element={<ThreatDetection key={selectedId??"none"} organization={selected}/>}/>
          <Route path="/events" element={<SecurityEvents key={selectedId??"none"} organization={selected}/>}/>
          <Route path="/endpoints" element={<Endpoints key={selectedId??"none"} organization={selected}/>}/>
          <Route path="/assets" element={<Assets key={selectedId??"none"} organization={selected}/>}/>
          <Route path="/audit" element={<Audit key={selectedId??"none"} organization={selected}/>}/>
          {groups.flatMap(group => group.links).filter(item => item.path !== '/' && item.path !== '/roadmap' && item.path !== '/identity' && item.path !== '/settings' && item.path !== '/audit' && item.path !== '/assets' && item.path !== '/endpoints' && item.path !== '/events' && item.path !== '/threats' && item.path !== '/network' && item.path !== '/vulnerabilities' && item.path !== '/threat-intelligence').map(item => <Route key={item.path} path={item.path} element={<Operations key={item.path+selectedId} org={selectedId} title={item.label}/>}/>)}
          <Route path="*" element={<section className="panel empty"><h1>Page not found</h1><Link className="button secondary" to="/">Return to overview</Link></section>}/>
        </Routes>
        <footer><span>© Hauzral Technologies</span><span>CyberShield · Phase 23 integration checks</span></footer>
      </main>
    </div>
  </div>
}

function ModulePage({ item }: { item: typeof groups[number]['links'][number] }) {
  return <><section className="page-heading"><div><h1>{item.label}</h1><p>{item.description}</p></div></section>
  <section className="panel empty"><div className="empty-icon"><item.icon size={34}/></div><span className="tag">PLANNED · PHASE {item.phase}</span><h2>{item.label + ' is not enabled yet'}</h2><p>{item.description} This module will become functional after the required foundation and access controls are implemented.</p><Link className="button secondary" to="/roadmap">View roadmap <ArrowRight size={15}/></Link></section></>
}

function Roadmap() {
 return <>
 <section className="page-heading"><div><div className="eyebrow">PHASE 21 · HARDENING</div>
 <h1>Development roadmap</h1><p>20 workstreams · Lab and sandbox features use synthetic data. Customer rollout is pending.</p>
 </div><Link className="button secondary" to="/">Return to overview</Link></section>
 <section className="panel roadmap-list">{phases.map(([title,detail,status],i)=>
 <div className="roadmap-row" key={title}><div className="phase-number">{String(i+1).padStart(2,'0')}</div>
 <div><strong>{title}</strong><p>{detail}</p></div><span className="pill">{status}</span></div>)}</section>
 </>
}

export default App
