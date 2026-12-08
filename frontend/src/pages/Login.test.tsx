import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'

import { getSession } from '../api/session'
import { mockApi } from '../test/api-mock'
import { healthOk, makeAlert, renderApp } from '../test/render'

const operator = { token: 't-op', username: 'operator', role: 'operator' as const }
const alerts = { 'GET /api/v1/alerts': { json: [makeAlert(1)] } }

async function logIn(user: ReturnType<typeof userEvent.setup>, password: string) {
  await user.type(screen.getByLabelText('Login'), 'admin')
  await user.type(screen.getByLabelText('Hasło'), password)
  await user.click(screen.getByRole('button', { name: 'Zaloguj się' }))
}

describe('Login', () => {
  it('shows login form instead of the app and fetches no data without session', () => {
    const calls = mockApi({})
    renderApp('/alerts', { session: null })

    expect(screen.getByRole('heading', { name: 'Logowanie' })).toBeInTheDocument()
    expect(screen.queryByRole('navigation')).not.toBeInTheDocument()
    expect(calls).toHaveLength(0)
  })

  it('opens the requested page after successful login', async () => {
    const calls = mockApi({
      ...healthOk,
      ...alerts,
      'POST /api/v1/auth/login': { json: { token: 'abc', username: 'admin', role: 'admin', expires_at: '' } },
    })
    const user = userEvent.setup()
    renderApp('/alerts', { session: null })

    await logIn(user, 'sekret')

    expect(await screen.findByRole('heading', { name: 'Alerty' })).toBeInTheDocument()
    expect(calls[0].body).toEqual({ username: 'admin', password: 'sekret' })
    expect(getSession()).toEqual({ token: 'abc', username: 'admin', role: 'admin' })
  })

  it('shows the reason when login fails', async () => {
    mockApi({ 'POST /api/v1/auth/login': { status: 401, json: { detail: 'Błędny login lub hasło.' } } })
    const user = userEvent.setup()
    renderApp('/', { session: null })

    await logIn(user, 'zle')

    expect(await screen.findByText('Błędny login lub hasło.')).toBeInTheDocument()
    expect(getSession()).toBeNull()
  })

  it('returns to login when the token is rejected', async () => {
    mockApi({ ...healthOk, 'GET /api/v1/alerts': { status: 401, json: { detail: 'Wymagane zalogowanie.' } } })
    renderApp('/alerts')

    expect(await screen.findByRole('heading', { name: 'Logowanie' })).toBeInTheDocument()
  })

  it('logs out from the sidebar', async () => {
    mockApi({ ...healthOk, ...alerts })
    const user = userEvent.setup()
    renderApp('/')

    await user.click(await screen.findByRole('button', { name: 'Wyloguj' }))

    expect(screen.getByRole('heading', { name: 'Logowanie' })).toBeInTheDocument()
    expect(getSession()).toBeNull()
  })
})

describe('Operator role', () => {
  it('cannot delete alerts but can change their status', async () => {
    mockApi({ ...healthOk, ...alerts })
    renderApp('/alerts/1', { session: operator })

    expect(await screen.findByText('Usuwanie alertów wymaga roli administratora.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Usuń alert/ })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Rozwiązany' })).toBeEnabled()
  })

  it('can only read the detection config', async () => {
    mockApi({
      ...healthOk,
      ...alerts,
      'GET /api/v1/detection/config': {
        json: { batch_size: 5000, parameters: { common: { batch_size: 5000 } }, anomaly_types: [] },
      },
    })
    renderApp('/settings', { session: operator })

    expect(await screen.findByLabelText('Rozmiar partii (batch)')).toHaveAttribute('readonly')
    expect(screen.getByRole('button', { name: 'Przywróć domyślne' })).toBeDisabled()
  })
})
