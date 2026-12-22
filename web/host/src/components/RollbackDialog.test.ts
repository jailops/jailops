import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import RollbackDialog from './RollbackDialog.vue'
import { session } from '@jailops/shared/composables/session'
import { Client, getClient, setClient, type RawRequest, type Transport } from '@jailops/shared/api/client'
import { POLL_MS } from '@jailops/shared/composables/ops'
import { demoTransport } from '@/demo/transport'

const snap = { metadata: { name: 's1', created_at: '2026-01-01T00:00:00Z' }, spec: { jail: 'web' }, status: { written_bytes: 3 * 1024 ** 2 } }

/** The demo server, recording every request it is sent. */
function recorded(): { sent: RawRequest[] } {
  const inner = demoTransport({ speed: 1000 })
  const sent: RawRequest[] = []
  const t: Transport = { request: (r) => { sent.push(r); return inner.request(r) }, stream: (p, h) => inner.stream(p, h) }
  const c = new Client(t)
  c.setRequestFilter((p) => p + (p.includes('?') ? '&' : '?') + 'project=web')
  setClient(c)
  return { sent }
}

async function settle(until: () => boolean): Promise<void> {
  const deadline = Date.now() + 20000
  for (let i = 0; i < 20 || (!until() && Date.now() < deadline); i++) {
    await flushPromises()
    await new Promise((r) => setTimeout(r, 5))
  }
}

describe('RollbackDialog', () => {
  const before = getClient()
  const poll = POLL_MS.value
  beforeEach(() => {
    POLL_MS.value = 1
    session.info = { api_extensions: ['jail_rollback_scopes'] } as never
  })
  afterEach(() => {
    setClient(before)
    POLL_MS.value = poll
  })

  it('requires the jail name for data scope and shows bytes', async () => {
    const w = mount(RollbackDialog, { props: { open: true, jail: 'web', snapshots: [snap as never] }, global: { stubs: { Teleport: true } } })
    await w.vm.$nextTick()
    const go = () => w.get('[data-test="rollback-go"]')
    expect(go().attributes('aria-disabled')).toBe('false')
    await w.findAll('input[type="radio"]')[1].setValue(true)
    expect(go().attributes('aria-disabled')).toBe('true')
    expect(w.get('[data-test="rollback-why"]').text()).toContain('Type web')
    expect(w.get('[data-test="stake"]').text()).toBe('3 MiB')
    await w.get('form').trigger('submit')
    expect(w.emitted('done')).toBeFalsy()
    expect(w.get('#rb-confirm-err').text()).toContain('does not match')
    await w.get('#rb-confirm').setValue('web')
    expect(go().attributes('aria-disabled')).toBe('false')
    expect(w.find('[data-test="rollback-why"]').exists()).toBe(false)
  })

  it('a root rollback names no snapshot: it goes back to the snapshot of the latest upgrade', async () => {
    const { sent } = recorded()
    const w = mount(RollbackDialog, { props: { open: true, jail: 'build', snapshots: [snap as never] }, global: { stubs: { Teleport: true } } })
    await w.vm.$nextTick()
    // the snapshot picker belongs to data and all
    expect(w.find('#rb-snap').exists()).toBe(false)
    expect(w.find('[data-test="rollback-why"]').exists()).toBe(false)
    await w.get('form').trigger('submit')
    await settle(() => !!w.emitted('done') || w.text().includes('invalid'))
    const body = sent.find((r) => r.method === 'POST' && r.path.includes('/jails/build/rollback'))?.body as Record<string, unknown> | undefined
    expect(body).toEqual({ scope: 'root', confirm_data_loss: false })
    expect(w.emitted('done')).toBeTruthy()
    // data and all pick their snapshot
    await w.findAll('input[type="radio"]')[1].setValue(true)
    expect(w.find('#rb-snap').exists()).toBe(true)
  })

  it('the demo server refuses a snapshot with scope root, as the daemon does', async () => {
    const { sent } = recorded()
    await expect(getClient().mutate('POST', '/jails/build/rollback', { scope: 'root', snapshot: 's1' })).rejects.toMatchObject({ code: 'invalid' })
    expect(sent.length).toBe(1)
  })

  it('with no snapshot a root rollback can still be asked for; data says to pick one', async () => {
    const w = mount(RollbackDialog, { props: { open: true, jail: 'build', snapshots: [] }, global: { stubs: { Teleport: true } } })
    await w.vm.$nextTick()
    expect(w.find('[data-test="rollback-why"]').exists()).toBe(false)
    await w.findAll('input[type="radio"]')[1].setValue(true)
    expect(w.get('[data-test="rollback-why"]').text()).toContain('Choose a snapshot')
  })
})
