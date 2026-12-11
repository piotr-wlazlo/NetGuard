import { expect } from '@playwright/test'

import type { AlertDto } from '../../support/api-client'
import type { FlowPayload } from '../../support/flow-builder'
import type { BddApi } from './api'
import { normalTraffic } from './traffic'

/** Typ alertu z klucza grupy „TYP|źródło|cel” (netguard/alert_engine.py). */
export function alertType(alert: AlertDto): string {
  return alert.group_key?.split('|')[0] ?? ''
}

/** Tworzy alert danego typu przez analizę ruchu z użyciem domyślnych progów. */
export async function seedAlert(api: BddApi, type: string): Promise<AlertDto> {
  switch (type) {
    case 'PORT_SCAN':
      return api.seedPortScanAlert()
    case 'BRUTE_FORCE':
      return api.seedBruteForceAlert()
    case 'DDOS':
      return api.seedDdosAlert()
    default:
      throw new Error(`Nieznany typ anomalii: ${type}`)
  }
}

/** Jeden poprawny przepływ TCP; kroki walidacji psują w nim pojedyncze pole. */
export function validFlow(): FlowPayload {
  return { ...normalTraffic(1)[0]!, source_ip: '10.0.0.1', destination_ip: '10.0.0.2' }
}

/** Wartość z tabeli Gherkina: "null" -> null, liczba całkowita -> number, reszta jako tekst. */
export function parseCell(value: string): unknown {
  if (value === 'null') return null
  if (/^-?\d+$/.test(value)) return Number(value)
  return value
}

export function expectStatus(actual: number | undefined, expected: number, body: unknown): void {
  expect(actual, `Kod odpowiedzi; treść: ${JSON.stringify(body).slice(0, 400)}`).toBe(expected)
}
