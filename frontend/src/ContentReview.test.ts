import {expect,test} from 'vitest'
import {fingerprint} from './ContentReview'

test('local file fingerprint ignores filename and detects changes',async()=>{
 const digest=await fingerprint(new File(['abc'],'one'))
 expect(digest).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
 expect(await fingerprint(new File(['abc'],'other'))).toBe(digest)
 expect(await fingerprint(new File(['xyz'],'one'))).not.toBe(digest)
 await expect(fingerprint({size:17000000} as File)).rejects.toThrow()
})
