import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { defineComponent, h } from 'vue'
import FirewallTest from './FirewallTest.vue'
import { Client, getClient, setClient } from '@jailops/shared/api/client'
import { session } from '@jailops/shared/composables/session'
import { demoTransport } from '@/demo/transport'
import { server } from '@/demo/data'
import { projectState } from '@/composables/project'
import { withProject } from '@/lib/projectScope'
import { api } from '@/api/endpoints'

async function until(ok: () => boolean): Promise<void> {
  const deadline = Date.now() + 20000
  while (!ok() && Date.now() < deadline) {
    await flushPromises()
    await new Promise((r) => setTimeout(r, 5))
  }
  expect(ok()).toBe(true)
}

// A connection that the default blocks names the policy of the project that would allow it but that no jail uses.
describe('the hints of the firewall test', () => {
  const before = getClient()
  let w: VueWrapper | null = null
  beforeEach(() => {
    setClient(new Client(demoTransport({ speed: 1000 })))
    Object.assign(session, { authed: true, info: server(), role: 'admin', global: true, user: 'alice', projects: [] })
    projectState.current = 'web'
    api.setProjectFilter((p) => withProject(p, 'web'))
  })
  afterEach(() => {
    w?.unmount()
    w = null
    api.setProjectFilter(null)
    setClient(before)
  })

  async function ask(port: string): Promise<VueWrapper> {
    const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/:p(.*)*', component: defineComponent({ render: () => h('div') }) }] })
    await router.push({ path: '/firewall', query: { tab: 'test', from: 'jail:web', to: 'jail:db', proto: 'tcp', port } })
    w = mount(FirewallTest, { global: { plugins: [router] } })
    await until(() => w!.find('[data-test="fwtest-result"]').exists())
    return w
  }

  it('shows the unattached policy and the command that attaches it', async () => {
    const v = await ask('9100')
    expect(v.get('[data-test="fwtest-hints"]').text()).toContain('policy metrics rule 1 would allow this but is attached to no jail: jailops firewall policy attach metrics db')
  })
  it('shows no panel when no policy would allow it', async () => {
    const v = await ask('9101')
    expect(v.find('[data-test="fwtest-hints"]').exists()).toBe(false)
  })
})
