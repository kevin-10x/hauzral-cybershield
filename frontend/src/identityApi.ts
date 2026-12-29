export interface Account { id: string; email: string; full_name: string; mfa_enabled: boolean; created_at: string }
export interface Credentials { access_token: string; token_type: 'bearer'; expires_in: number; user: Account }
export interface Organization { id: string; name: string; slug: string; role: string; permissions: string[]; created_at: string }
export interface Member { user_id: string; full_name: string; email: string; role: string; created_at: string }
export interface Invitation { id: string; email: string; role: string; expires_at: string; accepted_at: string | null; revoked_at: string | null }
export interface InvitationCreated extends Invitation { token: string }

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) { super(message); this.name = 'ApiError' }
}

export type ApiOptions = { method?: 'GET'|'POST'|'PATCH'|'DELETE'; body?: unknown }
export async function identityRequest<T>(path: string, options: ApiOptions = {}, token?: string, fetcher = fetch): Promise<T> {
  const method = options.method ?? 'GET'
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (method !== 'GET') headers['X-CS-Request'] = '1'
  if (options.body !== undefined) headers['Content-Type'] = 'application/json'
  if (token) headers.Authorization = 'Bearer ' + token
  let response: Response
  try {
    response = await fetcher('/api/v1' + path, {
      method, headers, credentials: 'same-origin', cache: 'no-store',
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: AbortSignal.timeout(15000),
    })
  } catch {
    throw new ApiError(0, 'network_error', 'Cannot connect to CyberShield. Check the backend and try again.')
  }
  if (!response.ok) {
    let detail: {code?: string; message?: string} = {}
    try { detail = (await response.json()).error ?? {} } catch { /* no error envelope */ }
    const message = response.status === 503 ? 'Identity service is unavailable. Configure the migrated PostgreSQL database, restricted login and encryption key.' :
      response.status === 429 ? 'Too many attempts. Wait before trying again.' :
      response.status === 422 ? 'Check the entered details and try again.' :
      detail.message || 'Request could not be completed.'
    throw new ApiError(response.status, detail.code || 'request_failed', message)
  }
  return (response.status === 204 ? undefined : await response.json()) as T
}

export const errorMessage = (error: unknown) => error instanceof Error ? error.message : 'Request could not be completed.'
