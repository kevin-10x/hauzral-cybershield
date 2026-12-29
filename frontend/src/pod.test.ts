import {expect,test} from 'vitest'
import {inspectPod} from './pod'
const pod=(spec:unknown)=>JSON.stringify({apiVersion:'v1',kind:'Pod',spec})
const pinned={image:'test@sha256:'+'a'.repeat(64)}
test('only four derived flags leave the parser',()=>{
 const result=inspectPod(pod({securityContext:{runAsNonRoot:true},
 containers:[{...pinned,env:[{value:'private'}]}]}))
 expect(result).toEqual({host_network:false,root_user:false,privileged:false,mutable_image:false})
})
test('checks init and ephemeral containers and overrides',()=>{
 expect(inspectPod(pod({securityContext:{runAsUser:1000},hostNetwork:true,
 containers:[pinned],initContainers:[{image:'lab',securityContext:{privileged:true}}],
 ephemeralContainers:[{...pinned,securityContext:{runAsUser:0}}]})))
 .toEqual({host_network:true,root_user:true,privileged:true,mutable_image:true})
})
test('unknown user is a review flag',()=>{
 expect(inspectPod(pod({containers:[pinned]})).root_user).toBe(true)
})
test('rejects malformed configurations',()=>{
 for(const value of ['{}','x'.repeat(65537),pod({containers:[]}),pod({containers:[pinned],hostNetwork:'false'})])
 expect(()=>inspectPod(value)).toThrow()
})
