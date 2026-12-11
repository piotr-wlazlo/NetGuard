import { Then, When } from '@cucumber/cucumber'
import type { DataTable } from '@cucumber/cucumber'
import { expect } from '@playwright/test'

import type { AlertDto } from '../../support/api-client'
import type { NetGuardWorld } from '../support/world'
import { attackFlows } from '../support/attacks'

const OPERATIONS = {
  odczytu: 'GET',
  'zmiany statusu': 'PUT',
  usunięcia: 'DELETE',
} as const

When(
  /^wykonam operację (odczytu|zmiany statusu|usunięcia) na alercie o id (\d+)$/,
  async function (this: NetGuardWorld, operation: keyof typeof OPERATIONS, id: string) {
    const method = OPERATIONS[operation]
    const body = method === 'PUT' ? { status: 'RESOLVED' } : undefined
    await this.send(method, `/api/v1/alerts/${id}${method === 'PUT' ? '/status' : ''}`, body)
  },
)

Then('komunikat błędu to {string}', function (this: NetGuardWorld, message: string) {
  expect((this.lastResponse?.body as { detail?: unknown })?.detail).toBe(message)
})

When(
  'prześlę do importu PCAP plik {string} zawierający {string}',
  async function (this: NetGuardWorld, name: string, content: string) {
    const started = performance.now()
    const response = await this.request.post('/api/v1/analysis/pcap?method=rules', {
      multipart: { file: { name, mimeType: 'application/octet-stream', buffer: Buffer.from(content) } },
      failOnStatusCode: false,
    })
    const text = await response.text()
    this.lastResponse = {
      method: 'POST',
      path: '/api/v1/analysis/pcap',
      status: response.status(),
      body: text ? JSON.parse(text) : null,
      durationMs: performance.now() - started,
    }
    this.responses.push(this.lastResponse)
  },
)

When('w jednej paczce wyślę ruch:', async function (this: NetGuardWorld, table: DataTable) {
  const flows = table.hashes().flatMap(({ atak, źródło, cel, skala }) =>
    attackFlows(atak!, Number(skala), źródło === '(wiele)' ? undefined : źródło, cel),
  )
  this.lastAnalysis = await this.api.analyzeFlows(flows)
})

Then('powstają alerty o tytułach:', function (this: NetGuardWorld, table: DataTable) {
  const expected = table.hashes().map(({ tytuł }) => tytuł)
  const actual = this.lastAnalysis!.alerts.map((alert: AlertDto) => alert.title)
  expect([...actual].sort()).toEqual([...expected].sort())
  this.note(this.lastAnalysis!.alerts.map((a) => `${a.title} [${a.priority}]`).join('\n'))
})

Then('każdy nowy alert ma status {string}', function (this: NetGuardWorld, status: string) {
  for (const alert of this.lastAnalysis!.alerts) expect(alert.status).toBe(status)
})
