import { useState } from 'react'
import type { FormEvent } from 'react'

import { request } from '../api/client'
import { setSession } from '../api/session'
import type { LoginResponse } from '../api/types'
import { InlineError } from '../components/States'
import { usePageTitle } from '../lib/use-page-title'

export function Login() {
  usePageTitle('Logowanie')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const { token, username: name, role } = await request<LoginResponse>('/api/v1/auth/login', {
        method: 'POST',
        json: { username: username.trim(), password },
      })
      setSession({ token, username: name, role })
    } catch (failure) {
      setError(failure)
      setBusy(false)
    }
  }

  return (
    <main className="login">
      <div className="login-brand">
        <img className="brand-crest" src="/logo.svg" alt="" width={67} height={46} />
        <span className="brand-name">NetGuard</span>
      </div>
      <section className="card login-card" aria-labelledby="login-title">
        <div className="card-header">
          <h1 className="card-title" id="login-title">
            Logowanie
          </h1>
        </div>
        <form className="card-body login-form" onSubmit={(event) => void submit(event)}>
          <div className="field">
            <label htmlFor="login-user">Login</label>
            <input
              id="login-user"
              className="input"
              autoComplete="username"
              autoFocus
              required
              value={username}
              onChange={(event) => setUsername(event.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="login-password">Hasło</label>
            <input
              id="login-password"
              className="input"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </div>
          {error !== null && <InlineError error={error} />}
          <button type="submit" className="btn btn-primary" disabled={busy || !username.trim() || !password}>
            {busy ? 'Logowanie…' : 'Zaloguj się'}
          </button>
        </form>
      </section>
    </main>
  )
}
