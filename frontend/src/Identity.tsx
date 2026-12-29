import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { Check, Copy, KeyRound, LockKeyhole, MailPlus, Plus, ShieldCheck, Users } from 'lucide-react'
import { useAuth } from './auth'
import { errorMessage, type Organization, type Member, type Invitation, type InvitationCreated } from './identityApi'

type Props = {organizations:Organization[]; selected:Organization|undefined; select:(id:string)=>void; reload:()=>Promise<void>; loading:boolean; organizationError:string}
const roles = ['admin','analyst','auditor','viewer']
const roleLabel = (role:string)=>role[0].toUpperCase()+role.slice(1)

function FormError({message}:{message:string}) {return message ? <div className="form-error" role="alert">{message}</div>:null}
function CopyValue({value,label}:{value:string;label:string}) {
  const [copied,setCopied]=useState(false)
  return <div className="secret-value"><code>{value}</code><button className="button secondary" type="button" aria-label={label} onClick={async()=>{try{await navigator.clipboard.writeText(value);setCopied(true)}catch{setCopied(false)}}}>{copied?<Check size={15}/>:<Copy size={15}/>} {copied?'Copied':'Copy'}</button></div>
}
function Box({title,description,children}:{title:string;description?:string;children:ReactNode}) {
  return <section className="panel identity-panel"><div className="panel-head"><div><h2>{title}</h2>{description&&<p>{description}</p>}</div></div>{children}</section>
}
export default function Identity(props:Props) {
  const {user,request}=useAuth()
  const [tab,setTab]=useState<'organizations'|'security'>('organizations')
  const [name,setName]=useState('')
  const [inviteToken,setInviteToken]=useState('')
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  async function run(event:FormEvent,action:()=>Promise<void>) {
    event.preventDefault();setBusy(true);setError('')
    try{await action()}catch(e){setError(errorMessage(e))}finally{setBusy(false)}
  }
  async function create(){const org=await request<Organization>('/organizations',{method:'POST',body:{name}});setName('');await props.reload();props.select(org.id)}
  async function join(){const org=await request<Organization>('/organizations/invitations/accept',{method:'POST',body:{token:inviteToken.trim()}});setInviteToken('');await props.reload();props.select(org.id)}
  return <><section className="page-heading"><div><div className="eyebrow">ACCOUNT & ORGANIZATION</div><h1>Identity & access</h1><p>Manage your organization membership, permissions and account security.</p></div></section>
    <div className="identity-tabs"><button className={tab==='organizations'?'active':''} onClick={()=>setTab('organizations')}><Users size={17}/> Organizations</button><button className={tab==='security'?'active':''} onClick={()=>setTab('security')}><LockKeyhole size={17}/> Account security {user?.mfa_enabled&&<Check size={14}/>}</button></div>
    {tab==='security'? <Security/> : <>
      <div className="identity-top"><Box title="Your organizations"><FormError message={props.organizationError}/>{props.loading?<p className="muted-copy">Loading memberships…</p>:props.organizations.length===0?<p className="muted-copy">You are not a member of any organization. Create one or accept an invitation.</p>:<div className="org-list">{props.organizations.map(org=><button key={org.id} onClick={()=>props.select(org.id)} className={'org-option '+(props.selected?.id===org.id?'chosen':'')}><span className="org-icon">{org.name.slice(0,1).toUpperCase()}</span><span><strong>{org.name}</strong><small>{roleLabel(org.role)}</small></span>{props.selected?.id===org.id&&<Check size={18}/>}</button>)}</div>}</Box>
      <Box title="Create or join" description="Invitations are shared privately by your organization administrator."><FormError message={error}/><form className="inline-form" onSubmit={e=>run(e,create)}><label>Organization name<input required minLength={2} maxLength={120} value={name} onChange={e=>setName(e.target.value)} placeholder="New organization"/></label><button className="button primary" disabled={busy}><Plus size={15}/> Create</button></form><div className="form-divider"/><form className="inline-form" onSubmit={e=>run(e,join)}><label>Invitation token<input required minLength={30} maxLength={128} value={inviteToken} onChange={e=>setInviteToken(e.target.value)} placeholder="Paste token" autoComplete="off"/></label><button className="button secondary" disabled={busy}>Accept invitation</button></form></Box></div>
      {props.selected && <OrganizationDetails key={props.selected.id} org={props.selected} reload={props.reload}/>}
    </>}
  </>
}
function OrganizationDetails({org,reload}:{org:Organization;reload:()=>Promise<void>}) {
  const {request}=useAuth()
  const [name,setName]=useState(org.name)
  const [members,setMembers]=useState<Member[]>([])
  const [invites,setInvites]=useState<Invitation[]>([])
  const [email,setEmail]=useState('')
  const [role,setRole]=useState('viewer')
  const [created,setCreated]=useState<InvitationCreated|null>(null)
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [success,setSuccess]=useState('')
  const can=(permission:string)=>org.permissions.includes(permission)
  const listMembers=can('members:read'), listInvites=can('members:invite')
  const allowedRoles=org.role==='owner'?roles:roles.filter(r=>r!=='admin')
  async function fetchDetails() {
    setMembers(listMembers?await request<Member[]>(`/organizations/${org.id}/members`):[])
    setInvites(listInvites?await request<Invitation[]>(`/organizations/${org.id}/invitations`):[])
  }
  useEffect(()=>{let active=true;setName(org.name);setMembers([]);setInvites([]);setError('')
    void Promise.all([listMembers?request<Member[]>(`/organizations/${org.id}/members`):Promise.resolve([]),listInvites?request<Invitation[]>(`/organizations/${org.id}/invitations`):Promise.resolve([])]).then(([m,i])=>{if(active){setMembers(m);setInvites(i)}}).catch(e=>{if(active)setError(errorMessage(e))})
    return()=>{active=false}
  },[org.id,org.name,listMembers,listInvites,request])
  async function execute(action:()=>Promise<void>,message:string) {setBusy(true);setError('');setSuccess('');try{await action();setSuccess(message)}catch(e){setError(errorMessage(e))}finally{setBusy(false)}}
  async function rename(e:FormEvent){e.preventDefault();await execute(async()=>{await request(`/organizations/${org.id}`,{method:'PATCH',body:{name}});await reload()},'Organization renamed.')}
  async function invite(e:FormEvent){e.preventDefault();await execute(async()=>{const result=await request<InvitationCreated>(`/organizations/${org.id}/invitations`,{method:'POST',body:{email,role}});setCreated(result);setEmail('');await fetchDetails()},'Invitation created.')}
  const manageable=(member:Member)=>can('members:manage')&&member.role!=='owner'&&(org.role==='owner'||member.role!=='admin')
  return <div className="identity-detail">
    <Box title={org.name} description={`Your role: ${roleLabel(org.role)} · ${org.permissions.length} assigned permissions`}>
      <FormError message={error}/>{success&&<div role="status" className="form-success">{success}</div>}
      <div className="permissions">{org.permissions.map(permission=><span className="pill" key={permission}>{permission}</span>)}</div>
      {can('org:update')&&<form className="inline-form" onSubmit={rename}><label>Organization name<input required minLength={2} maxLength={120} value={name} onChange={e=>setName(e.target.value)}/></label><button className="button secondary" disabled={busy||name===org.name}>Save name</button></form>}
    </Box>
    {listMembers&&<Box title="Members" description="Role changes are enforced by the server on subsequent requests."><div className="table-scroll"><table className="identity-table"><thead><tr><th>Member</th><th>Role</th><th>Actions</th></tr></thead><tbody>{members.map(member=><tr key={member.user_id}><td><strong>{member.full_name}</strong><small>{member.email}</small></td><td><span className="pill">{roleLabel(member.role)}</span></td><td>{manageable(member)?<div className="member-actions"><select aria-label={`Role for ${member.full_name}`} value={member.role} disabled={busy} onChange={e=>{void execute(async()=>{await request(`/organizations/${org.id}/members/${member.user_id}`,{method:'PATCH',body:{role:e.target.value}});await fetchDetails();await reload()},'Member role updated.')}}>{allowedRoles.map(r=><option key={r} value={r}>{roleLabel(r)}</option>)}</select><button className="button danger" disabled={busy} onClick={()=>{if(confirm(`Remove ${member.full_name} from ${org.name}?`))void execute(async()=>{await request(`/organizations/${org.id}/members/${member.user_id}`,{method:'DELETE'});await fetchDetails();await reload()},'Member removed.')}}>Remove</button></div>:<span className="muted-copy">—</span>}</td></tr>)}</tbody></table></div>{members.length===0&&<p className="muted-copy">No member records loaded.</p>}</Box>}
    {listInvites&&<Box title="Invitations" description="Tokens expire after 48 hours. Share a token privately with the intended recipient; no email is sent."><form className="invite-form" onSubmit={invite}><label>Email address<input type="email" required value={email} onChange={e=>setEmail(e.target.value)} placeholder="colleague@example.com"/></label><label>Role<select value={role} onChange={e=>setRole(e.target.value)}>{allowedRoles.map(r=><option key={r} value={r}>{roleLabel(r)}</option>)}</select></label><button className="button primary" disabled={busy}><MailPlus size={16}/> Create invitation</button></form>
      {created&&<div className="secret-panel"><strong>Copy this private invitation token now</strong><p>It will not be displayed again after you close this panel.</p><CopyValue value={created.token} label="Copy invitation token"/><button className="button secondary" onClick={()=>setCreated(null)}>Done</button></div>}
      {invites.length>0&&<div className="table-scroll"><table className="identity-table"><thead><tr><th>Invitee</th><th>Role</th><th>Status</th><th/></tr></thead><tbody>{invites.map(inv=>{const state=inv.revoked_at?'Revoked':inv.accepted_at?'Accepted':new Date(inv.expires_at)<new Date()?'Expired':'Pending';return <tr key={inv.id}><td>{inv.email}<small>{new Date(inv.expires_at).toLocaleString()}</small></td><td>{roleLabel(inv.role)}</td><td><span className="pill">{state}</span></td><td>{state==='Pending'&&(org.role==='owner'||inv.role!=='admin')&&<button className="button danger" disabled={busy} onClick={()=>void execute(async()=>{await request(`/organizations/${org.id}/invitations/${inv.id}`,{method:'DELETE'});await fetchDetails()},'Invitation revoked.')}>Revoke</button>}</td></tr>})}</tbody></table></div>}</Box>}
  </div>
}
function Security() {
  const {user,request,reloadUser}=useAuth()
  const [password,setPassword]=useState('')
  const [code,setCode]=useState('')
  const [secret,setSecret]=useState('')
  const [recovery,setRecovery]=useState<string[]>([])
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [success,setSuccess]=useState('')
  async function execute(e:FormEvent,action:()=>Promise<void>) {e.preventDefault();setBusy(true);setError('');setSuccess('');try{await action()}catch(err){setError(errorMessage(err))}finally{setBusy(false)}}
  async function setup(){const result=await request<{secret:string}>('/auth/mfa/setup',{method:'POST',body:{password}});setSecret(result.secret);setPassword('');setCode('')}
  async function verify(){const result=await request<{recovery_codes:string[]}>('/auth/mfa/verify',{method:'POST',body:{code}});setRecovery(result.recovery_codes);setSecret('');setCode('');await reloadUser();setSuccess('Authenticator enabled.')}
  async function disable(){await request('/auth/mfa/disable',{method:'POST',body:{password,code}});setPassword('');setCode('');setRecovery([]);await reloadUser();setSuccess('Authenticator disabled.')}
  return <div className="identity-top"><Box title="Account details"><div className="profile-detail"><span className="org-icon">{user?.full_name.slice(0,1).toUpperCase()}</span><div><strong>{user?.full_name}</strong><p>{user?.email}</p></div></div><p className="muted-copy">Email verification and password recovery are not yet connected.</p></Box>
  <Box title="Multi-factor authentication" description="Use a time-based authenticator app or a one-time recovery code."><FormError message={error}/>{success&&<div role="status" className="form-success">{success}</div>}<div className="mfa-status"><ShieldCheck size={21}/><strong>{user?.mfa_enabled?'Authenticator enabled':'Authenticator not enabled'}</strong><span className={'pill '+(user?.mfa_enabled?'current':'')}>{user?.mfa_enabled?'Active':'Optional'}</span></div>
  {recovery.length>0&&<div className="secret-panel"><strong>Save these recovery codes now</strong><p>Each code can be used once. Store them somewhere private; we cannot display them again.</p><div className="recovery-grid">{recovery.map(c=><code key={c}>{c}</code>)}</div><button className="button secondary" onClick={()=>setRecovery([])}>I've saved my codes</button></div>}
  {user?.mfa_enabled?<form className="form-stack" onSubmit={e=>execute(e,disable)}><label>Current password<input required type="password" autoComplete="current-password" value={password} onChange={e=>setPassword(e.target.value)}/></label><label>Authenticator or recovery code<input required value={code} onChange={e=>setCode(e.target.value)} autoComplete="one-time-code"/></label><button className="button danger" disabled={busy}>Disable authenticator</button></form>:secret?<form className="form-stack" onSubmit={e=>execute(e,verify)}><p className="muted-copy">Add a time-based account named CyberShield in your authenticator app using this secret. Setup expires after 10 minutes.</p><CopyValue value={secret} label="Copy authenticator secret"/><label>Six-digit verification code<input required inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoComplete="one-time-code" value={code} onChange={e=>setCode(e.target.value)}/></label><div className="member-actions"><button className="button primary" disabled={busy}>Verify and enable</button><button type="button" className="button secondary" onClick={()=>{setSecret('');setCode('')}}>Cancel</button></div></form>:<form className="form-stack" onSubmit={e=>execute(e,setup)}><label>Confirm current password<input required type="password" autoComplete="current-password" value={password} onChange={e=>setPassword(e.target.value)}/></label><button className="button primary" disabled={busy}><KeyRound size={16}/> Set up authenticator</button></form>}
  </Box></div>
}
