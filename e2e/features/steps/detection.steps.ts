import { Then, When } from '@cucumber/cucumber'
import { expect } from '@playwright/test'

import { FlowBuilder } from '../../support/flow-builder'
import type { NetGuardWorld } from '../support/world'

/* ST-01: przepływy -> detekcja regułowa -> alert z uzasadnieniem zapisany w bazie. */

When(
  'host {string} wyśle po {int} pakiecie na {int} różnych portów hosta {string}',
  async function (this: NetGuardWorld, source: string, packets: number, ports: number, target: string) {
    const flows = new FlowBuilder()
      .from(source)
      .to(target)
      .portScan(ports)
      .map((flow) => ({ ...flow, packet_count: packets }))
    this.lastAnalysis = await this.api.analyzeFlows(flows)
    this.alert = this.lastAnalysis.alerts[0]
  },
)

Then('analiza obejmuje {int} przepływów', function (this: NetGuardWorld, count: number) {
  expect(this.lastAnalysis?.flow_count).toBe(count)
})

Then('nie wykryto żadnej anomalii', function (this: NetGuardWorld) {
  expect(this.lastAnalysis?.detection_count).toBe(0)
  expect(this.lastAnalysis?.detections).toEqual([])
})

Then('nie powstał żaden alert', function (this: NetGuardWorld) {
  expect(this.lastAnalysis?.alert_count).toBe(0)
  expect(this.lastAnalysis?.alerts).toEqual([])
})

Then(
  'analiza wykrywa {int} przepływów typu {string}',
  function (this: NetGuardWorld, count: number, type: string) {
    expect(this.lastAnalysis?.detection_count).toBe(count)
    for (const detection of this.lastAnalysis!.detections) expect(detection.anomaly_type).toBe(type)
  },
)

Then(
  'każdy przepływ zostaje wykryty jako {string} metodą {string} z priorytetem {string}',
  function (this: NetGuardWorld, type: string, method: string, severity: string) {
    const analysis = this.lastAnalysis!
    expect(analysis.detection_count).toBe(analysis.flow_count)
    for (const detection of analysis.detections) {
      expect(detection).toMatchObject({ anomaly_type: type, detection_method: method, severity })
    }
    this.note(`Pewność detekcji: ${analysis.detections[0]?.confidence}, uzasadnienie: ${analysis.detections[0]?.explanation}`)
  },
)

Then('powstaje dokładnie {int} nowy alert', function (this: NetGuardWorld, count: number) {
  expect(this.lastAnalysis?.alert_count).toBe(count)
  expect(this.lastAnalysis?.alerts).toHaveLength(count)
})

Then('alert ma status {string} i priorytet {string}', function (this: NetGuardWorld, status: string, priority: string) {
  expect(this.alert).toMatchObject({ status, priority })
})

Then('tytuł alertu to {string}', function (this: NetGuardWorld, title: string) {
  expect(this.alert?.title).toBe(title)
})

Then('uzasadnienie alertu zawiera {string}', function (this: NetGuardWorld, text: string) {
  expect(this.alert?.description).toContain(text)
})

Then(
  'uzasadnienie alertu podaje liczbę przepływów {int} i pewność detekcji',
  function (this: NetGuardWorld, flows: number) {
    const description = this.alert?.description ?? ''
    expect(description.startsWith(`${flows} flows, `), description).toBe(true)
    expect(description).toMatch(/confidence (high|medium|low) \(0\.\d{2}\)$/)
    this.note(`Opis alertu: ${description}`)
  },
)

Then('alert odczytany ponownie z bazy przez API jest identyczny', async function (this: NetGuardWorld) {
  expect(await this.api.getAlert(this.alert!.id)).toEqual(this.alert)
})
