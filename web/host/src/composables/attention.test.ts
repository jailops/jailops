import { describe, expect, it } from 'vitest'
import { attention } from './attention'
import type { Backup } from '@jailops/shared/api/types'

const backup = (kind: string | undefined, jail: string, extra: Partial<Backup['status']> = {}): Backup =>
  ({
    metadata: { name: jail + '-1', created_at: '2026-11-30T03:00:00Z' },
    spec: { kind, jail, snapshot: jail + '-1' },
    status: { verified: false, ...extra },
  }) as unknown as Backup

describe('attention', () => {
  it('asks for a restore test of a jail and a volume but not of the state of the host', () => {
    const out = attention({ backups: [backup(undefined, 'web'), backup('volume', 'data'), backup('state', 'host-state')] })
    const keys = out.map((a) => a.key)
    expect(keys).toContain('bunver:web')
    expect(keys).toContain('bunver:volume:data')
    expect(keys.some((k) => k.includes('host-state'))).toBe(false)
  })

  it('still reports a failed state backup', () => {
    const out = attention({ backups: [backup('state', 'host-state', { failed: true })] })
    expect(out.map((a) => a.key)).toEqual(['bfail:host-state-1'])
  })
})
