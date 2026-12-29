import { useState } from 'react'

export async function fingerprint(file: File) {
  if (file.size > 16*1024*1024) throw Error('Choose a file up to 16 MiB.')
  const hash = await crypto.subtle.digest('SHA-256', await file.arrayBuffer())
  return Array.from(new Uint8Array(hash), b=>b.toString(16).padStart(2,'0')).join('')
}

export function FileReview({compare,submit}:{compare?:boolean,submit:(digest:string)=>void}){
  const [error,fail]=useState('')
  return <label>{compare?'Compare with original':'Set file baseline'}
    <input type="file" onChange={async e=>{
      const file=e.target.files?.[0]
      e.target.value=''
      if (!file) return
      fail('')
      try {submit(await fingerprint(file))}
      catch {fail('Hashing requires a secure context and a file up to 16 MiB.')}
    }}/>{error&&<span role="alert">{error}</span>}
  </label>
}

export function ContentReview({submit}:{submit:(action:string,extra:object)=>void}){
  return <section className="panel">
    <h3>Email and file security</h3>
    <p>Use invented message details. Links are never opened. Only warning categories are retained.</p>
    <form onSubmit={e=>{
      e.preventDefault()
      submit('review_email',{message:Object.fromEntries(new FormData(e.currentTarget))})
    }}>
      <label>Sender domain <input name="sender" maxLength={253} required placeholder="sender.test"/></label>
      <label>Reply domain <input name="reply" maxLength={253}/></label>
      <label>Subject <input name="subject" maxLength={200}/></label>
      <label>Link text <input name="link" maxLength={1000} placeholder="https://example.test"/></label>
      <label>Attachment extension <input name="attachment" maxLength={10} placeholder="pdf"/></label>
      <button>Review message</button>
    </form>
    <h3>File integrity</h3>
    <p>Only a SHA-256 digest leaves this browser. Keep a trusted original for comparison. A matching digest does not establish file safety.</p>
    <FileReview submit={digest=>submit('baseline',{digest})}/>
  </section>
}
