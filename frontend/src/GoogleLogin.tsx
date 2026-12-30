import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useAuth } from './auth'
import { ApiError, errorMessage, identityRequest } from './identityApi'

type Response = {credential:string}
type GoogleApi = {
  initialize(options:{client_id:string,nonce:string,callback:(r:Response)=>void}):void
  renderButton(element:HTMLElement,opts:Record<string,string|number>):void
}
declare global {interface Window { google?:{accounts:{id:GoogleApi}} }}
let script:Promise<GoogleApi>|undefined
function loadGoogle(){
  if(!script) script=new Promise<GoogleApi>((resolve,reject)=>{
    const tag=document.createElement('script')
    tag.src='https://accounts.google.com/gsi/client'
    tag.onload=()=>window.google?.accounts.id ? resolve(window.google.accounts.id) : reject()
    tag.onerror=()=>reject()
    document.head.appendChild(tag)
  })
  return script
}

export default function GoogleLogin({onStep}:{onStep:(active:boolean)=>void}){
  const {authenticate}=useAuth()
  const target=useRef<HTMLDivElement>(null)
  const [step,setStep]=useState<'choose'|'setup'|'mfa'>('choose')
  const [credential,setCredential]=useState('')
  const [input,setInput]=useState('')
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [ready,setReady]=useState(false)
  async function submit(token:string,stage:typeof step,value:string){
    setBusy(true);setError('')
    try {
      await authenticate('/auth/google',{credential:token,...(stage==='setup'?{password:value}:stage==='mfa'?{code:value}:{})})
    } catch(e){
      if(e instanceof ApiError && (e.code==='google_setup'||e.code==='mfa_required')){
        onStep(true);setCredential(token);setInput('');setStep(e.code==='google_setup'?'setup':'mfa')
      } else setError(errorMessage(e))
    } finally {setBusy(false)}
  }
  useEffect(()=>{
    let active=true
    const start=async()=>{
      try {
        const api=await loadGoogle()
        if(!active)return
        const config=await identityRequest<{nonce:string,client_id:string}>('/auth/google/config',{method:'POST'})
        if(!active||!target.current)return
        if(!config.client_id)throw new Error()
        api.initialize({...config,callback:({credential})=>{if(active)void submit(credential,'choose','')}})
        api.renderButton(target.current,{type:'standard',theme:'outline',size:'large',text:'continue_with',width:280})
        setReady(true)
      }catch{if(active)setError('Google sign-in could not load. Check your connection and reload.')}
    }
    void start()
    return ()=>{active=false}
  },[])
  function finish(e:FormEvent){e.preventDefault();void submit(credential,step,input)}
  return <div className="form-stack">
    <div hidden={step!=='choose'||busy} ref={target}/>
    {(!ready&&!error||busy)&&<p role="status">{busy?'Verifying…':'Loading Google sign-in…'}</p>}
    {error&&<div role="alert" className="form-error">{error} <a href="/">Start over</a></div>}
    {step!=='choose'&&<form className="form-stack" onSubmit={finish}>
      <label>{step==='setup'?'Create a CyberShield password':'Authenticator or recovery code'}
        <input autoFocus required autoComplete={step==='setup'?'new-password':'one-time-code'} type={step==='setup'?'password':'text'} minLength={step==='setup'?12:1} maxLength={step==='setup'?128:40} value={input} onChange={e=>setInput(e.target.value)}/>
      </label>
      {step==='setup'&&<small>Use at least 12 characters. Never enter your Google password here.</small>}
      <button className="button primary" disabled={busy}>{step==='setup'?'Finish creating account':'Verify and sign in'}</button>
      <a href="/">Cancel</a>
    </form>}
  </div>
}
