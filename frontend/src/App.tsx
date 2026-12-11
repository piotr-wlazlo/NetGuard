import { useQueryClient } from '@tanstack/react-query'
import { useEffect } from 'react'
import { Route, Routes } from 'react-router-dom'

import { useSession } from './api/session'
import { Layout } from './components/Layout'
import { Alerts } from './pages/Alerts'
import { Analysis } from './pages/Analysis'
import { Dashboard } from './pages/Dashboard'
import { Login } from './pages/Login'
import { NotFound } from './pages/NotFound'
import { Settings } from './pages/Settings'

export function App() {
  const session = useSession()
  const queryClient = useQueryClient()

  // po wylogowaniu kasujemy pobrane dane, żeby nie zobaczył ich następny użytkownik
  useEffect(() => {
    if (!session) queryClient.clear()
  }, [session, queryClient])

  if (!session) return <Login />

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="alerts" element={<Alerts />} />
        <Route path="alerts/:id" element={<Alerts />} />
        <Route path="analysis" element={<Analysis />} />
        <Route path="settings" element={<Settings />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  )
}
