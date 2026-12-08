import { useSyncExternalStore } from 'react'

export type Role = 'admin' | 'operator'

export interface Session {
  token: string
  username: string
  role: Role
}

export const SESSION_KEY = 'netguard.session'

function read(): Session | null {
  try {
    const value = JSON.parse(window.localStorage.getItem(SESSION_KEY) ?? 'null') as Partial<Session> | null
    return value?.token && value.username && value.role ? (value as Session) : null
  } catch {
    return null
  }
}

let current: Session | null = read()
const listeners = new Set<() => void>()

export function getSession(): Session | null {
  return current
}

/** Zapisuje zalogowanego użytkownika (null = wylogowanie) i odświeża widoki. */
export function setSession(session: Session | null): void {
  current = session
  try {
    if (session) window.localStorage.setItem(SESSION_KEY, JSON.stringify(session))
    else window.localStorage.removeItem(SESSION_KEY)
  } catch {
    // np. zablokowany magazyn: sesja zostaje w pamięci do zamknięcia karty
  }
  listeners.forEach((listener) => listener())
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export function useSession(): Session | null {
  return useSyncExternalStore(subscribe, getSession)
}

/** Tylko do ukrywania przycisków; o dostępie i tak decyduje API. */
export function useIsAdmin(): boolean {
  return useSession()?.role !== 'operator'
}
