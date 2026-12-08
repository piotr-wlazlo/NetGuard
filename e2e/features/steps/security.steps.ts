import { Given, Then, When } from '@cucumber/cucumber'
import { expect } from '@playwright/test'

import { parseCell, seedAlert, validFlow } from '../support/helpers'
import { normalTraffic } from '../support/traffic'
import type { NetGuardWorld } from '../support/world'

/* ST-05: walidacja danych, odporność na wstrzyknięcia, ochrona konfiguracji. */

const ANALYSIS = '/api/v1/analysis/flows'

When(
  'wyślę do analizy przepływ TCP, w którym pole {string} ma wartość {string}',
  async function (this: NetGuardWorld, field: string, value: string) {
    const flow = { ...validFlow(), [field]: parseCell(value) }
    await this.send('POST', ANALYSIS, { flows: [flow] })
  },
)

Given('w systemie istnieje alert {string}', async function (this: NetGuardWorld, type: string) {
  this.alerts.set(type, await seedAlert(this.api, type))
})

When(
  'wyślę żądanie {word} {string}',
  async function (this: NetGuardWorld, method: string, path: string) {
    await this.send(method as 'GET' | 'DELETE', path)
  },
)

When(
  'wyślę do analizy przepływ, którego nazwa źródła to {string}',
  async function (this: NetGuardWorld, name: string) {
    await this.send('POST', ANALYSIS, { flows: [{ ...validFlow(), source_name: name }] })
  },
)

When('wyślę do analizy uszkodzony dokument JSON', async function (this: NetGuardWorld) {
  await this.send('POST', ANALYSIS, '{"flows": [{"source_ip": "10.0.0.1",', { raw: true })
})

When('wyślę do analizy {int} przepływów w jednym żądaniu', async function (this: NetGuardWorld, count: number) {
  await this.send('POST', ANALYSIS, { flows: normalTraffic(count) })
})

When(
  'wyślę do analizy żądanie z nieznaną metodą detekcji {string}',
  async function (this: NetGuardWorld, method: string) {
    await this.send('POST', `${ANALYSIS}?method=${encodeURIComponent(method)}`, { flows: [validFlow()] })
  },
)

Then('alert {string} nadal istnieje w bazie bez zmian', async function (this: NetGuardWorld, type: string) {
  const seeded = this.alerts.get(type)!
  expect(await this.api.getAlert(seeded.id)).toEqual(seeded)
})

// wyrażenie regularne zamiast Cucumber Expression: treść JSON zawiera cudzysłowy i nawiasy klamrowe
When(/^wyślę zmianę konfiguracji detekcji: (.+)$/, async function (this: NetGuardWorld, body: string) {
  await this.send('PUT', '/api/v1/detection/config', body, { raw: true })
})

Then('próg {string} ma wartość {int}', async function (this: NetGuardWorld, name: string, value: number) {
  const { parameters } = await this.api.getConfig()
  expect(parameters.common?.[name]).toBe(value)
})
