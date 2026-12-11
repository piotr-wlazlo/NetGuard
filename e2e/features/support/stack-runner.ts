import './env'

import { spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'

import { API_URL, backendServer, findPython } from '../../stack/servers'

/*
 * Start i zatrzymanie backendu dla Cucumbera. Suita BDD testuje wyłącznie REST API, więc uruchamiamy
 * tylko FastAPI na jednorazowej bazie SQLite (ta sama definicja serwera co w testach UI: stack/servers.ts).
 */

/** Adres REST API, pod który idą żądania scenariuszy. */
export const BASE_URL = process.env.E2E_BASE_URL ?? API_URL

const START_TIMEOUT_MS = 90_000

async function responds(url: string): Promise<boolean> {
  try {
    await fetch(url, { signal: AbortSignal.timeout(2_000) })
    return true
  } catch {
    return false
  }
}

function stop(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.pid === undefined) return Promise.resolve()
  return new Promise((done) => {
    child.once('exit', () => done())
    try {
      // cała grupa procesów: uvicorn może mieć procesy potomne
      if (process.platform === 'win32') child.kill()
      else process.kill(-child.pid!, 'SIGTERM')
    } catch {
      done()
    }
    setTimeout(() => {
      if (child.exitCode === null) child.kill('SIGKILL')
      done()
    }, 5_000).unref()
  })
}

/** Uruchamia backend; zwraca funkcję, która go zatrzymuje. */
export async function startStack(): Promise<() => Promise<void>> {
  if (process.env.E2E_BASE_URL) {
    if (process.env.E2E_ALLOW_DESTRUCTIVE !== '1') {
      throw new Error(
        `E2E_BASE_URL=${process.env.E2E_BASE_URL}: scenariusze kasują alerty i resetują konfigurację. ` +
          'Jeśli to świadome, ustaw też E2E_ALLOW_DESTRUCTIVE=1.',
      )
    }
    return async () => {}
  }

  findPython() // czytelny błąd, gdy brak środowiska Pythona z backendem
  const spec = backendServer()
  if (await responds(spec.url)) {
    if (process.env.E2E_REUSE_SERVERS === '1') return async () => {}
    throw new Error(
      `Port z ${spec.url} jest zajęty. Zatrzymaj tamten proces, zmień port (BDD_API_PORT) ` +
        'albo ustaw E2E_REUSE_SERVERS=1, jeśli to serwer testowy.',
    )
  }

  const child = spawn(spec.command, spec.args, {
    cwd: spec.cwd,
    env: { ...process.env, ...spec.env },
    stdio: ['ignore', 'ignore', 'pipe'],
    detached: process.platform !== 'win32',
  })
  let stderr = ''
  child.stderr?.on('data', (chunk: Buffer) => {
    stderr = (stderr + chunk.toString()).slice(-4_000)
  })

  const deadline = Date.now() + START_TIMEOUT_MS
  while (!(await responds(spec.url))) {
    if (child.exitCode !== null || Date.now() > deadline) {
      await stop(child)
      throw new Error(`Backend nie wystartował pod ${spec.url} (kod wyjścia: ${child.exitCode}).\n${stderr}`)
    }
    await new Promise((done) => setTimeout(done, 250))
  }

  return () => stop(child)
}
