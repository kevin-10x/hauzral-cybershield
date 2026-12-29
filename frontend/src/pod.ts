// Read only the security fields. Never send the manifest, names or environment.
function object(value:unknown): Record<string,unknown> {
  if(!value || typeof value!=='object'||Array.isArray(value))throw Error('Invalid object')
  return value as Record<string,unknown>
}
function flag(value:unknown) {
  if(value===undefined)return false
  if(typeof value!=='boolean')throw Error('Expected boolean')
  return value
}
export function inspectPod(raw:string) {
  if(raw.length>65536)throw Error('Oversized manifest')
  const pod=object(JSON.parse(raw))
  if(pod.apiVersion!=='v1'||pod.kind!=='Pod')throw Error('Expected Pod')
  const spec=object(pod.spec)
  const base=object(spec.securityContext??{})
  const groups=[spec.containers,spec.initContainers??[],spec.ephemeralContainers??[]]
  if(!Array.isArray(spec.containers)||!spec.containers.length)throw Error('Missing containers')
  const findings={host_network:flag(spec.hostNetwork),root_user:false,privileged:false,mutable_image:false}
  for(const group of groups){
    if(!Array.isArray(group)||group.length>100)throw Error('Invalid containers')
    for(const item of group){
      const container=object(item)
      const ctx=object(container.securityContext??{})
      const user=ctx.runAsUser??base.runAsUser
      const enforced=flag(ctx.runAsNonRoot??base.runAsNonRoot)
      if(user!==undefined&&(typeof user!=='number'||!Number.isSafeInteger(user)||user<0))throw Error('Invalid uid')
      if(typeof container.image!=='string'||!container.image.trim())throw Error('Missing image')
      if(!/@sha256:[a-f0-9]{64}$/.test(container.image))findings.mutable_image=true
      if(user===0||(user===undefined&&!enforced))findings.root_user=true
      if(flag(ctx.privileged))findings.privileged=true
    }
  }
  return findings
}
