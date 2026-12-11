import { Given, Then, When } from '@cucumber/cucumber'
import { expect } from '@playwright/test'

import { attackFlows } from '../support/attacks'
import { alertType, expectStatus } from '../support/helpers'
import type { NetGuardWorld } from '../support/world'

When('nastąpi atak {string} o skali {int}', async function (this: NetGuardWorld, type: string, scale: number) {
  this.lastAnalysis = await this.api.analyzeFlows(attackFlows(type, scale))
  this.alert = this.lastAnalysis.alerts[0]
})

When('ustawię próg {string} na {int}', async function (this: NetGuardWorld, name: string, value: number) {
  await this.send('PUT', '/api/v1/detection/config', { common: { [name]: value } })
})

Given('próg {string} ustawiono na {int}', async function (this: NetGuardWorld, name: string, value: number) {
  const response = await this.send('PUT', '/api/v1/detection/config', { common: { [name]: value } })
  expectStatus(response.status, 200, response.body)
})

When('zresetuję konfigurację detekcji', async function (this: NetGuardWorld) {
  await this.send('POST', '/api/v1/detection/reset')
})

Then('alert dotyczy ataku {string}', function (this: NetGuardWorld, type: string) {
  expect(alertType(this.alert!)).toBe(type)
  this.note(`Alert: ${this.alert?.title}`)
})

When('pobiorę listę typów anomalii', async function (this: NetGuardWorld) {
  await this.send('GET', '/api/v1/detection/types')
})

Then('lista zawiera dokładnie typy {string}', function (this: NetGuardWorld, types: string) {
  const body = this.lastResponse?.body as { types: string[] }
  expect([...body.types].sort()).toEqual(types.split(',').map((t) => t.trim()).sort())
})

Then('konfiguracja detekcji podaje te same typy anomalii', async function (this: NetGuardWorld) {
  const { types } = this.lastResponse?.body as { types: string[] }
  const config = await this.api.getConfig()
  expect([...config.anomaly_types].sort()).toEqual([...types].sort())
})

Then('konfiguracja detekcji zawiera parametry metod {string}', async function (this: NetGuardWorld, methods: string) {
  const { parameters } = await this.api.getConfig()
  expect(Object.keys(parameters).sort()).toEqual(methods.split(',').map((m) => m.trim()).sort())
  this.note(JSON.stringify(parameters))
})
