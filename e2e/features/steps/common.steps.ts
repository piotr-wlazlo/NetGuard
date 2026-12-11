import { Given, Then } from '@cucumber/cucumber'
import { expect } from '@playwright/test'

import { expectStatus } from '../support/helpers'
import type { NetGuardWorld } from '../support/world'

/* Kroki wspólne dla wielu funkcji: stan początkowy i sprawdzanie odpowiedzi HTTP. */

Given('system ma domyślne progi detekcji', async function (this: NetGuardWorld) {
  const { parameters } = await this.api.getConfig()
  expect(parameters.common).toMatchObject({
    port_scan_min_ports: 100,
    brute_force_min_attempts: 20,
    ddos_min_sources: 200,
    small_flow_packets: 3,
  })
})

Given('baza alertów jest pusta', async function (this: NetGuardWorld) {
  expect(await this.api.listAlerts()).toEqual([])
})

Then('API odpowiada kodem {int}', function (this: NetGuardWorld, code: number) {
  expectStatus(this.lastResponse?.status, code, this.lastResponse?.body)
})

Then('odpowiedź wskazuje błąd walidacji', function (this: NetGuardWorld) {
  const body = this.lastResponse?.body as { detail?: unknown } | undefined
  expect(body?.detail, 'FastAPI zwraca opis błędu w polu „detail”').toBeTruthy()
  this.note(`Odpowiedź: ${JSON.stringify(body?.detail).slice(0, 300)}`)
})

Then('w bazie nie ma żadnego alertu', async function (this: NetGuardWorld) {
  expect(await this.api.listAlerts()).toHaveLength(0)
})

Then('w bazie jest dokładnie {int} alert', async function (this: NetGuardWorld, count: number) {
  expect(await this.api.listAlerts()).toHaveLength(count)
})

Then('żadne z żądań nie zakończyło się błędem serwera 5xx', function (this: NetGuardWorld) {
  const serverErrors = this.responses.filter((response) => response.status >= 500)
  expect(serverErrors, 'Odpowiedzi 5xx').toEqual([])
  this.note(this.responses.map((r) => `${r.method} ${r.path.slice(0, 80)} -> ${r.status}`).join('\n'))
})
