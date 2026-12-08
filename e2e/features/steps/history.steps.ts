import { Given, Then, When } from '@cucumber/cucumber'
import type { DataTable } from '@cucumber/cucumber'
import { expect } from '@playwright/test'

import type { AlertDto } from '../../support/api-client'
import { FlowBuilder } from '../../support/flow-builder'
import type { AlertStatus } from '../support/api'
import { alertType, expectStatus, seedAlert } from '../support/helpers'
import type { NetGuardWorld } from '../support/world'

/* ST-06: dane historyczne, filtrowanie po statusie, kolejność i integralność danych, czas odpowiedzi. */

Given('w systemie istnieją alerty:', async function (this: NetGuardWorld, table: DataTable) {
  for (const { typ, status } of table.hashes()) {
    let alert = await seedAlert(this.api, typ!)
    if (status !== 'NEW') alert = await this.api.setAlertStatus(alert.id, status as AlertStatus)
    this.alerts.set(typ!, alert)
  }
})

Given(
  'w systemie istnieje {int} alertów skanowania portów z różnych hostów',
  async function (this: NetGuardWorld, count: number) {
    for (let index = 0; index < count; index++) {
      const result = await this.api.analyzeFlows(
        new FlowBuilder().from(`10.66.0.${index + 1}`).to('10.0.0.5').portScan(150),
      )
      expect(result.alert_count).toBe(1)
    }
    expect(await this.api.listAlerts()).toHaveLength(count)
  },
)

Given(
  '{int} z nich mają status {string}, a {int} status {string}',
  async function (this: NetGuardWorld, first: number, firstStatus: string, second: number, secondStatus: string) {
    // najstarsze alerty, żeby zmiana statusu nie mogła wpłynąć na kolejność od najnowszych
    const oldest = (await this.api.listAlerts()).reverse()
    for (const alert of oldest.slice(0, first)) await this.api.setAlertStatus(alert.id, firstStatus as AlertStatus)
    for (const alert of oldest.slice(first, first + second)) await this.api.setAlertStatus(alert.id, secondStatus as AlertStatus)
  },
)

When('pobiorę z API alerty o statusie {string}', async function (this: NetGuardWorld, status: string) {
  await this.send('GET', `/api/v1/alerts?status=${encodeURIComponent(status)}`)
  expectStatus(this.lastResponse?.status, 200, this.lastResponse?.body)
  this.apiAlerts = this.lastResponse!.body as AlertDto[]
  for (const alert of this.apiAlerts) expect(alert.status).toBe(status)
})

When('pobiorę z API wszystkie alerty', async function (this: NetGuardWorld) {
  await this.send('GET', '/api/v1/alerts')
  expectStatus(this.lastResponse?.status, 200, this.lastResponse?.body)
  this.apiAlerts = this.lastResponse!.body as AlertDto[]
})

Then('API odpowiada w czasie poniżej {int} ms', function (this: NetGuardWorld, limit: number) {
  const { durationMs } = this.lastResponse!
  this.note(`Czas odpowiedzi API: ${durationMs.toFixed(1)} ms (limit: ${limit} ms)`)
  expect(durationMs).toBeLessThan(limit)
})

Then('API zwraca wyłącznie alerty typów {string}', function (this: NetGuardWorld, types: string) {
  const expected = types === '(brak)' ? [] : types.split(',').map((type) => type.trim())
  expect(this.apiAlerts.map(alertType).sort()).toEqual(expected.sort())
})

Then('każdy zwrócony alert ma ten sam status w bazie', async function (this: NetGuardWorld) {
  for (const alert of this.apiAlerts) {
    expect(await this.api.getAlert(alert.id)).toEqual(alert)
  }
})

Then(
  'API zwraca {int} alertów od najnowszych \\(malejące id i data utworzenia)',
  function (this: NetGuardWorld, count: number) {
    const alerts = this.apiAlerts
    expect(alerts).toHaveLength(count)
    for (let i = 1; i < alerts.length; i++) {
      expect(alerts[i]!.id).toBeLessThan(alerts[i - 1]!.id)
      expect(alerts[i]!.created_at! <= alerts[i - 1]!.created_at!, `created_at #${alerts[i]!.id}`).toBe(true)
    }
  },
)

Then('liczby alertów według statusu wynoszą:', async function (this: NetGuardWorld, table: DataTable) {
  for (const { status, liczba } of table.hashes()) {
    await this.send('GET', `/api/v1/alerts?status=${status}`)
    const filtered = this.lastResponse!.body as AlertDto[]
    this.statusCounts.set(status!, filtered.length)
    expect(filtered, `filtr ?status=${status}`).toHaveLength(Number(liczba))
    // ta sama liczba w pełnej liście (spójność filtra z danymi)
    expect(this.apiAlerts.filter((alert) => alert.status === status)).toHaveLength(Number(liczba))
  }
  this.note([...this.statusCounts].map(([status, n]) => `${status}: ${n}`).join(', '))
})

Then('suma alertów z filtrów statusu równa się liczbie wszystkich alertów', function (this: NetGuardWorld) {
  const sum = [...this.statusCounts.values()].reduce((a, b) => a + b, 0)
  expect(sum).toBe(this.apiAlerts.length)
})

Then('każde zapytanie trwało poniżej {int} ms', function (this: NetGuardWorld, limit: number) {
  const times = this.responses.map((response) => response.durationMs)
  this.note(`Najdłuższe zapytanie: ${Math.max(...times).toFixed(1)} ms z ${times.length} (limit: ${limit} ms)`)
  for (const time of times) expect(time).toBeLessThan(limit)
})
