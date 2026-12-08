import { World, setWorldConstructor } from '@cucumber/cucumber'
import type { IWorldOptions } from '@cucumber/cucumber'
import type { APIRequestContext } from '@playwright/test'

import type { AlertDto } from '../../support/api-client'
import type { AnalysisWithDetections, BddApi } from './api'

/** Odpowiedź HTTP zapamiętana przez krok „Gdy …”, sprawdzana przez kroki „Wtedy …”. */
export interface RecordedResponse {
  method: string
  path: string
  status: number
  body: unknown
  durationMs: number
}

/**
 * World: obiekt `this` w każdym kroku. Cucumber tworzy NOWY egzemplarz dla każdego scenariusza,
 * więc stan (ostatnia odpowiedź, utworzone alerty) nie przecieka między scenariuszami.
 */
export class NetGuardWorld extends World {
  /** Wspólny kontekst HTTP (Playwright APIRequestContext) ustawiany w hooku Before. */
  request!: APIRequestContext
  /** Fasada REST API. */
  api!: BddApi

  lastResponse?: RecordedResponse
  /** Wszystkie odpowiedzi z kroków `send` w tym scenariuszu (np. do sprawdzenia, że nie było 5xx). */
  readonly responses: RecordedResponse[] = []
  lastAnalysis?: AnalysisWithDetections
  /** Alert, którego dotyczą kroki „Wtedy alert …”. */
  alert?: AlertDto
  /** Alerty utworzone w kroku „Zakładając…”, po nazwie typu (PORT_SCAN, BRUTE_FORCE, DDOS). */
  readonly alerts = new Map<string, AlertDto>()
  /** Moment wysłania danych, od którego liczymy czas reakcji (performance.now()). */
  startedAt = 0
  /** Adres atakującego w scenariuszu ze strumieniem ruchu (ST-03). */
  attacker?: string
  /** Alerty z ostatniego zapytania o listę alertów. */
  apiAlerts: AlertDto[] = []
  /** Liczba alertów zwrócona przez filtr każdego statusu (ST-06). */
  readonly statusCounts = new Map<string, number>()

  constructor(options: IWorldOptions) {
    super(options)
  }

  /** Surowe żądanie (bez rzucania wyjątku przy 4xx/5xx), z pomiarem czasu. Wynik w `lastResponse`. */
  async send(
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
    path: string,
    data?: unknown,
    options: { raw?: boolean } = {},
  ): Promise<RecordedResponse> {
    const started = performance.now()
    const response = await this.request.fetch(path, {
      method,
      data,
      // raw: treść wysyłana dokładnie tak, jak jest (np. uszkodzony JSON), z nagłówkiem JSON
      headers: options.raw ? { 'content-type': 'application/json' } : undefined,
      failOnStatusCode: false,
    })
    const durationMs = performance.now() - started
    const text = await response.text()
    let body: unknown = text
    try {
      body = text ? JSON.parse(text) : null
    } catch {
      // odpowiedź nie jest JSON-em; zostawiamy tekst
    }
    this.lastResponse = { method, path, status: response.status(), body, durationMs }
    this.responses.push(this.lastResponse)
    return this.lastResponse
  }

  /** Dopisuje wynik do raportu Cucumbera (widoczny pod krokiem w HTML/JSON). */
  note(text: string): void {
    this.log(text)
  }
}

setWorldConstructor(NetGuardWorld)
