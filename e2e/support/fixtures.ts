import { test as base } from '@playwright/test'

import { AlertsPage } from '../pages/alerts-page'
import { AnalysisPage } from '../pages/analysis-page'
import { DashboardPage } from '../pages/dashboard-page'
import { SettingsPage } from '../pages/settings-page'
import { ApiClient } from './api-client'
import { authState, login } from './auth'
import type { Session } from './auth'

interface NetGuardFixtures {
  /** Fasada REST API do przygotowania stanu i dodatkowych weryfikacji. */
  api: ApiClient
  dashboard: DashboardPage
  alertsPage: AlertsPage
  analysisPage: AnalysisPage
  settingsPage: SettingsPage
  /** Automatyczny: przed każdym testem czyści alerty i przywraca domyślną konfigurację. */
  cleanState: void
}

interface NetGuardWorkerFixtures {
  /** Zalogowany administrator, jeden na proces testowy. */
  session: Session
}

/**
 * Własne `test` z wstrzykiwanymi obiektami stron (mechanizm fixtures Playwrighta).
 * Wszystkie testy importują `test` i `expect` z tego pliku, a nie z '@playwright/test'.
 */
export const test = base.extend<NetGuardFixtures, NetGuardWorkerFixtures>({
  session: [
    async ({}, use, workerInfo) => {
      await use(await login(workerInfo.project.use.baseURL!))
    },
    { scope: 'worker' },
  ],

  storageState: async ({ session, baseURL }, use) => {
    await use(authState(baseURL!, session))
  },

  api: async ({ playwright, baseURL, session }, use) => {
    const context = await playwright.request.newContext({
      baseURL,
      extraHTTPHeaders: { Authorization: `Bearer ${session.token}` },
    })
    await use(new ApiClient(context))
    await context.dispose()
  },

  cleanState: [
    async ({ api }, use) => {
      await api.deleteAllAlerts()
      await api.resetConfig()
      await use()
    },
    { auto: true },
  ],

  dashboard: async ({ page }, use) => {
    await use(new DashboardPage(page))
  },
  alertsPage: async ({ page }, use) => {
    await use(new AlertsPage(page))
  },
  analysisPage: async ({ page }, use) => {
    await use(new AnalysisPage(page))
  },
  settingsPage: async ({ page }, use) => {
    await use(new SettingsPage(page))
  },
})

export { expect } from '@playwright/test'
