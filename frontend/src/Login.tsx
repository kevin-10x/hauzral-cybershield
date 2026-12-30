import GoogleLogin from './GoogleLogin'
import { useState, type FormEvent } from 'react'
import { ArrowRight, CheckCircle2, Eye, EyeOff, Fingerprint, LockKeyhole, ShieldCheck } from 'lucide-react'
import { useAuth } from './auth'
import { ApiError, errorMessage } from './identityApi'

export default function Login() {
  const hosted = location.hostname === "hauzral-cybershield.onrender.com"
  const { authenticate, initialError } = useAuth()
  const [googleActive,setGoogleActive] = useState(false)
  const [mode,setMode] = useState<'login'|'register'>('login')
  const [email,setEmail] = useState('')
  const [password,setPassword] = useState('')
  const [name,setName] = useState('')
  const [organization,setOrganization] = useState('')
  const [code,setCode] = useState('')
  const [mfa,setMfa] = useState(false)
  const [show,setShow] = useState(false)
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  async function submit(event: FormEvent) {
    event.preventDefault()
    setError('');setBusy(true)
    try {
      if (mode==='register') await authenticate('/auth/register',{email,password,full_name:name,organization_name:organization.trim() || null})
      else await authenticate('/auth/login',{email,password,...(mfa && code ? {code} : {})})
      setPassword('');setCode('')
    } catch(e) {
      if (e instanceof ApiError && e.code==='mfa_required') setMfa(true)
      else setError(errorMessage(e))
    } finally { setBusy(false) }
  }
  function changeMode(m:'login'|'register') {setMode(m);setMfa(false);setCode('');setError('');setPassword('')}
  return <div className="auth-screen">
    <aside className="auth-brand-panel">
      <div className="brand"><div className="brand-icon"><ShieldCheck size={25}/></div><div><strong>CYBER<span>SHIELD</span></strong><small>HAUZRAL TECHNOLOGIES</small></div></div>
      <div className="auth-message"><div className="shield-emblem"><ShieldCheck size={88} strokeWidth={1.2}/></div><p className="eyebrow">SECURITY OPERATIONS</p><h1>Manage security.<br/>Protect what matters.</h1><p>Sign in to your organization’s CyberShield workspace to manage authorized users and access.</p><div className="auth-benefit"><CheckCircle2 size={17}/> Organization-level permissions</div><div className="auth-benefit"><Fingerprint size={17}/> Authenticator and recovery codes</div></div>
      <div className="auth-footer">Hauzral Technologies · CyberShield</div>
    </aside>
    <main className="auth-form-panel"><div className="auth-card">
      <div className="auth-mobile-brand"><ShieldCheck size={25}/> CyberShield</div>
      <div className="auth-title-icon"><LockKeyhole size={22}/></div>
      <h1>{googleActive?'Complete Google sign-in':mode==='register'?'Create your account':mfa?'Verify your identity':'Sign in to CyberShield'}</h1>
      <p className="auth-subtitle">{googleActive?'Google has verified your email.':mode==='register'?hosted?'Verify your email with Google, then choose a CyberShield password.':'Create a personal account and optionally start an organization.':mfa?'Enter the code from your authenticator or a recovery code.':'Use your registered email and password.'}</p>
      {(error || initialError && !busy) && <div role="alert" className="form-error">{error || initialError}</div>}
      {hosted&&!mfa&&<GoogleLogin onStep={setGoogleActive}/>}
      {!googleActive&&hosted&&mode==='login'&&!mfa&&<p className="auth-subtitle">Or sign in with your CyberShield password</p>}
      {!googleActive&&(!hosted||mode==='login')&&<form className="form-stack"  onSubmit={submit}>
        {mode==='register' && <label>Full name<input required minLength={2} maxLength={120} autoComplete="name" value={name} onChange={e=>setName(e.target.value)} placeholder="Your full name"/></label>}
        <label>Email address<input required type="email" autoComplete="email" value={email} onChange={e=>{setEmail(e.target.value);setMfa(false);setCode('')}} placeholder="you@company.com"/></label>
        <label>Password<div className="password-field"><input required type={show?'text':'password'} autoComplete={mode==='register'?'new-password':'current-password'} minLength={mode==='register'?12:1} maxLength={128} value={password} onChange={e=>setPassword(e.target.value)} placeholder={mode==='register'?'At least 12 characters':'Enter your password'}/><button type="button" className="icon-button" onClick={()=>setShow(!show)} aria-label={show?'Hide password':'Show password'}>{show?<EyeOff size={17}/>:<Eye size={17}/>}</button></div></label>
        {mode==='register' && <label>Organization name <span className="optional">(optional)</span><input maxLength={120} value={organization} onChange={e=>setOrganization(e.target.value)} placeholder="Your business or organization"/></label>}
        {mfa && <label>Authenticator or recovery code<input required autoComplete="one-time-code" maxLength={40} value={code} onChange={e=>setCode(e.target.value)} placeholder="Enter code"/></label>}
        <button type="submit" className="button primary auth-submit" disabled={busy}>{busy?'Please wait…':mode==='register'?'Create account':mfa?'Verify and sign in':'Sign in'}<ArrowRight size={17}/></button>
      </form>}
      {!googleActive&&<div className="auth-toggle">{mode==='register'?'Already have an account?':'New to CyberShield?'} <button onClick={()=>changeMode(mode==='register'?'login':'register')} type="button" disabled={busy}>{mode==='register'?'Sign in':'Create an account'}</button></div>}
      <p className="auth-note">{hosted?<><a href="/privacy">Privacy policy</a> · Use test data only for security exercises. Live monitoring and payments are disabled.</>:'Local development only. Email verification is not enabled.'}</p>
    </div></main>
  </div>
}
