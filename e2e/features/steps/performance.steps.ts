import { Given, Then, When } from '@cucumber/cucumber'
import { expect } from '@playwright/test'

import { FlowBuilder } from '../../support/flow-builder'
import type { AnalysisWithDetections } from '../support/api'
import { normalTraffic } from '../support/traffic'
import type { NetGuardWorld } from '../support/world'

/* ST-03: przetwarzanie strumienia przepływów i czas od wysłania ruchu do dostępności alertu. */

const ANALYSIS = '/api/v1/analysis/flows?method=rules'

async function sendNormalBatches(world: NetGuardWorld, batches: number, size: number): Promise<void> {
  for (let batch = 0; batch < batches; batch++) {
    await world.send('POST', ANALYSIS, { flows: normalTraffic(size, batch) })
  }
}

const analyses = (world: NetGuardWorld) => world.responses.map((response) => response.body as AnalysisWithDetections)

When(
  'wyślę {int} paczek ruchu normalnego po {int} przepływów',
  async function (this: NetGuardWorld, batches: number, size: number) {
    await sendNormalBatches(this, batches, size)
  },
)

Then('każda paczka została przyjęta z kodem {int}', function (this: NetGuardWorld, code: number) {
  expect(this.responses.map((response) => response.status)).toEqual(this.responses.map(() => code))
})

Then('system przetworzył łącznie {int} przepływów', function (this: NetGuardWorld, total: number) {
  expect(analyses(this).reduce((sum, analysis) => sum + analysis.flow_count, 0)).toBe(total)
})

Then('ruch normalny nie wygenerował żadnej detekcji ani alertu', async function (this: NetGuardWorld) {
  expect(analyses(this).reduce((sum, analysis) => sum + analysis.detection_count, 0)).toBe(0)
  expect(await this.api.listAlerts()).toHaveLength(0)
})

Then(
  'przetworzenie każdej paczki trwało nie dłużej niż {int} s',
  function (this: NetGuardWorld, seconds: number) {
    const times = this.responses.map((response) => response.durationMs)
    this.note(`Czasy przetworzenia paczek [ms]: ${times.map((t) => t.toFixed(0)).join(', ')} (limit: ${seconds * 1000} ms)`)
    for (const time of times) expect(time, 'Czas przetworzenia paczki [ms]').toBeLessThanOrEqual(seconds * 1000)
  },
)

Given(
  'system przetworzył {int} paczki ruchu normalnego po {int} przepływów',
  async function (this: NetGuardWorld, batches: number, size: number) {
    await sendNormalBatches(this, batches, size)
    expect(this.responses.every((response) => response.status === 200)).toBe(true)
  },
)

When(
  'w kolejnej paczce {int} przepływów ruchu normalnego host {string} skanuje {int} portów hosta {string}',
  async function (this: NetGuardWorld, normal: number, attacker: string, ports: number, target: string) {
    const background = normalTraffic(normal, this.responses.length)
    const attack = new FlowBuilder().from(attacker).to(target).portScan(ports)
    // atak wpleciony co kilka przepływów w ruch normalny
    const step = Math.floor(background.length / attack.length)
    const mixed = background.flatMap((flow, index) =>
      index % step === 0 && attack.length > 0 ? [flow, attack.shift()!] : [flow],
    )
    mixed.push(...attack)
    this.attacker = attacker
    this.startedAt = performance.now()
    await this.send('POST', ANALYSIS, { flows: mixed })
    expect(this.lastResponse?.status).toBe(200)
  },
)

Then(
  'alert {string} jest dostępny w API w czasie nie dłuższym niż {int} s od wysłania paczki',
  async function (this: NetGuardWorld, title: string, seconds: number) {
    let latencyMs = Number.POSITIVE_INFINITY
    const deadline = this.startedAt + seconds * 1000 + 2_000
    while (performance.now() < deadline) {
      if ((await this.api.listAlerts()).some((alert) => alert.title === title)) {
        latencyMs = performance.now() - this.startedAt
        break
      }
      await new Promise((done) => setTimeout(done, 100))
    }
    this.note(`Czas od wysłania paczki do dostępności alertu w API: ${latencyMs.toFixed(0)} ms (limit: ${seconds * 1000} ms)`)
    expect(latencyMs, 'Czas reakcji [ms]').toBeLessThanOrEqual(seconds * 1000)
  },
)

Then('w tej paczce wykryto wyłącznie przepływy atakującego', function (this: NetGuardWorld) {
  const analysis = this.lastResponse!.body as AnalysisWithDetections
  const attackerFlows = analysis.detections.filter((d) => d.explanation?.includes(`${this.attacker} ->`))
  expect(analysis.detection_count).toBe(attackerFlows.length)
  expect(new Set(analysis.detections.map((d) => d.anomaly_type))).toEqual(new Set(['PORT_SCAN']))
  this.note(`Przepływów w paczce: ${analysis.flow_count}, detekcji: ${analysis.detection_count}, alertów: ${analysis.alert_count}`)
})
