import { AfterAll, Before, BeforeAll, setDefaultTimeout } from '@cucumber/cucumber'
import { request } from '@playwright/test'
import type { APIRequestContext } from '@playwright/test'

import { login } from '../../support/auth'
import { BddApi } from './api'
import { BASE_URL, startStack } from './stack-runner'
import type { NetGuardWorld } from './world'

/*
 * Hooki: kod wykonywany wokół scenariuszy (nie jest częścią opisu w Gherkinie).
 *   BeforeAll/AfterAll – raz na cały przebieg: start i stop backendu.
 *   Before             – przed każdym scenariuszem: czysty stan.
 */

setDefaultTimeout(30_000)

let stopStack: (() => Promise<void>) | undefined
let http: APIRequestContext | undefined

BeforeAll({ timeout: 120_000 }, async function () {
  stopStack = await startStack()
  // API wymaga zalogowania: cała suita działa jako administrator
  const { token } = await login(BASE_URL)
  http = await request.newContext({ baseURL: BASE_URL, extraHTTPHeaders: { Authorization: `Bearer ${token}` } })
  await new BddApi(http).health()
})

Before(async function (this: NetGuardWorld) {
  this.request = http!
  this.api = new BddApi(http!)
  // każdy scenariusz zaczyna od pustej listy alertów i domyślnych progów detekcji
  await this.api.deleteAllAlerts()
  await this.api.resetConfig()
})

AfterAll({ timeout: 30_000 }, async function () {
  await http?.dispose()
  await stopStack?.()
})
