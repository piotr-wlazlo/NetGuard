import type { APIRequestContext, APIResponse } from '@playwright/test'

import type { AlertDto } from '../../support/api-client'
import { ApiClient } from '../../support/api-client'
import type { FlowPayload } from '../../support/flow-builder'

export type AlertStatus = 'NEW' | 'ACKNOWLEDGED' | 'RESOLVED' | 'FALSE_POSITIVE'

export interface DetectionDto {
  id: number
  flow_id: number | null
  detection_method: string | null
  anomaly_type: string | null
  severity: string | null
  confidence: number | null
  explanation: string | null
}

export interface AnalysisWithDetections {
  flow_count: number
  detection_count: number
  detections: DetectionDto[]
  alert_count: number
  alerts: AlertDto[]
}

/**
 * Fasada REST API dla scenariuszy BDD. Dziedziczy wspólny `ApiClient` (seed, sprzątanie, konfiguracja)
 * bez zmieniania go i dodaje to, czego potrzebują scenariusze: filtr statusu, zmianę statusu
 * oraz pełny wynik analizy z listą detekcji.
 */
export class BddApi extends ApiClient {
  constructor(private readonly http: APIRequestContext) {
    super(http)
  }

  /** Alerty od najnowszych; opcjonalnie tylko o danym statusie (filtr po stronie API). */
  override async listAlerts(status?: AlertStatus): Promise<AlertDto[]> {
    return this.read<AlertDto[]>(await this.http.get('/api/v1/alerts', { params: status ? { status } : {} }))
  }

  async setAlertStatus(id: number, status: AlertStatus): Promise<AlertDto> {
    return this.read<AlertDto>(await this.http.put(`/api/v1/alerts/${id}/status`, { data: { status } }))
  }

  /** Analiza metodą regułową z pełną listą detekcji w odpowiedzi. */
  async analyzeFlows(flows: FlowPayload[]): Promise<AnalysisWithDetections> {
    return this.read<AnalysisWithDetections>(
      await this.http.post('/api/v1/analysis/flows?method=rules', { data: { flows } }),
    )
  }

  private async read<T>(response: APIResponse): Promise<T> {
    if (!response.ok()) throw new Error(`${response.url()} -> ${response.status()}: ${await response.text()}`)
    return (await response.json()) as T
  }
}
