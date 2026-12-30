import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import { ApiError, identityRequest, type Account, type ApiOptions, type Credentials } from './identityApi'

type AuthContextType = {
  user: Account | null
  loading: boolean
  initialError: string
  authenticate: (path: '/auth/login'|'/auth/register'|'/auth/google', body: unknown) => Promise<void>
  request: <T>(path: string, options?: ApiOptions) => Promise<T>
  reloadUser: () => Promise<void>
  logout: () => Promise<void>
}
const AuthContext = createContext<AuthContextType | null>(null)

async function withRefreshLock<T>(fn: () => Promise<T>): Promise<T> {
  // Serializes cookie rotation across tabs on browsers supporting Web Locks.
  if (navigator.locks) return navigator.locks.request('cybershield-refresh', fn)
  return fn()
}

export function AuthProvider({children}: {children: ReactNode}) {
  const [user,setUser] = useState<Account|null>(null)
  const [loading,setLoading] = useState(true)
  const [initialError,setInitialError] = useState('')
  const token = useRef<string|undefined>(undefined)
  const accountId = useRef<string|undefined>(undefined)
  const pending = useRef<Promise<Credentials>|null>(null)
  const initial = useRef(false)

  const apply = useCallback((credentials: Credentials) => {
    accountId.current = credentials.user.id
    token.current = credentials.access_token
    setUser(credentials.user)
    setInitialError('')
  }, [])

  const refresh = useCallback(() => {
    if (!pending.current) {
      pending.current = withRefreshLock(() => identityRequest<Credentials>('/auth/refresh',{method:'POST'}))
        .then(result => { if (accountId.current && result.user.id !== accountId.current) { token.current=undefined;accountId.current=undefined;setUser(null);throw new ApiError(401,"account_changed","Another tab changed the account. Sign in again.") }; apply(result); return result })
        .catch(error => { if (error instanceof ApiError && error.status === 401) { token.current = undefined; accountId.current=undefined; setUser(null) }; throw error })
        .finally(() => { pending.current = null })
    }
    return pending.current
  }, [apply])

  useEffect(() => {
    if (initial.current) return
    initial.current = true
    void refresh().catch(error => {
      if (!(error instanceof ApiError && error.status === 401)) setInitialError(error instanceof Error ? error.message : 'Identity unavailable')
    }).finally(() => setLoading(false))
  }, [refresh])

  const authenticate = useCallback(async (path: '/auth/login'|'/auth/register'|'/auth/google', body: unknown) => {
    const result = await withRefreshLock(() => identityRequest<Credentials>(path,{method:'POST',body}))
    apply(result)
  }, [apply])

  const request = useCallback(async <T,>(path: string, options: ApiOptions = {}) => {
    const previous = token.current
    if (!previous) throw new ApiError(401,'unauthenticated','Sign in to continue.')
    try { return await identityRequest<T>(path,options,previous) }
    catch(error) {
      if (!(error instanceof ApiError && error.status === 401) || options.method && options.method !== 'GET') throw error
      // Only retry GET automatically; a mutation must never be accidentally duplicated.
      if (token.current === previous) await refresh()
      return identityRequest<T>(path,options,token.current)
    }
  },[refresh])

  // Before a form mutation use a current token. If its token has expired, the server
  // rejects it; refresh once and let the user resubmit rather than reissue a mutation.
  const protectedRequest = useCallback(async <T,>(path:string, options:ApiOptions = {}) => {
    try { return await request<T>(path,options) }
    catch(error) {
      if (error instanceof ApiError && error.status === 401 && error.code === 'http_401' && options.method && options.method !== 'GET') {
        await refresh()
        throw new ApiError(401,'session_refreshed','Session refreshed. Submit the form again.')
      }
      throw error
    }
  },[request,refresh])

  const reloadUser = useCallback(async () => setUser(await request<Account>('/auth/me')), [request])
  const logout = useCallback(async () => {
    // Server must acknowledge revocation; don't claim logout if disconnected.
    await withRefreshLock(() => identityRequest<void>('/auth/logout',{method:'POST'},token.current))
    token.current = undefined
    accountId.current = undefined
    setUser(null)
  },[])
  return <AuthContext.Provider value={{user,loading,initialError,authenticate,request:protectedRequest,reloadUser,logout}}>{children}</AuthContext.Provider>
}
export function useAuth() {
  const auth = useContext(AuthContext)
  if (!auth) throw new Error('Missing AuthProvider')
  return auth
}
