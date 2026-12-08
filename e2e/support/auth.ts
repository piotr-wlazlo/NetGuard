/*
 * Logowanie w testach: raz bierzemy token z API i wstawiamy go jako gotową sesję do przeglądarki,
 * żeby każdy test zaczynał jako zalogowany administrator (bez przeklikiwania formularza).
 */
export const SESSION_KEY = 'netguard.session'

export interface Session {
  token: string
  username: string
  role: 'admin' | 'operator'
}

export async function login(baseURL: string): Promise<Session> {
  const response = await fetch(`${baseURL}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: process.env.NETGUARD_ADMIN_PASSWORD ?? 'netguard-admin' }),
  })
  if (!response.ok) throw new Error(`Logowanie w testach nieudane: ${response.status} ${await response.text()}`)
  const { token, username, role } = (await response.json()) as Session
  return { token, username, role }
}

/** Stan przeglądarki (storageState) z zalogowaną sesją dla danego adresu aplikacji. */
export function authState(baseURL: string, session: Session) {
  return {
    cookies: [],
    origins: [
      { origin: new URL(baseURL).origin, localStorage: [{ name: SESSION_KEY, value: JSON.stringify(session) }] },
    ],
  }
}
