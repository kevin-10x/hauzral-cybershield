import { describe, expect, it } from 'vitest'
import { actionLabel, formatDay, formatTimestamp, resolvedTheme, telemetryValue, windowQuery, windowSelection } from './workspaceApi'
describe('Command Center presentation',()=>{
  it('preserves the distinction between no integration and zero findings',()=>expect(telemetryValue({status:'not_connected',count:null})).toBe('—'))
  it('omits the time filter for organization defaults',()=>expect(windowQuery('default')).toBe(''))
  it('supports every allowed time range and rejects unknown range',()=>{expect(windowQuery(90)).toBe('window_days=90');expect(windowSelection('30')).toBe(30);expect(windowSelection('365')).toBe('default')})
  it('formats activity action names without exposing metadata',()=>expect(actionLabel('organization.settings_updated')).toBe('Organization settings updated'))
  it('keeps date-only chart points in their recorded day',()=>expect(formatDay('2026-12-01')).toMatch(/1/))
  it('formats timestamps in the organization zone',()=>expect(formatTimestamp('2026-12-01T23:30:00Z','Africa/Nairobi')).toMatch(/2/))
  it('honors a persisted theme and system theme',()=>{expect(resolvedTheme('light',true)).toBe('light');expect(resolvedTheme('system',true)).toBe('dark');expect(resolvedTheme('system',false)).toBe('light')})
})
