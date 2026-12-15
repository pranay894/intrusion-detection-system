import React from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import Sidebar from './components/Sidebar'
import TopNav from './components/TopNav'
import Dashboard from './pages/Dashboard'
import Incidents from './pages/Incidents'
import Timeline from './pages/Timeline'
import Responses from './pages/Responses'
import { useHealthCheck } from './hooks/useApi'

export default function App() {
  const { data: health, loading: healthLoading } = useHealthCheck()

  const isConnected = !healthLoading && ['healthy', 'ok'].includes(health?.status)

  return (
    <div className="flex h-screen bg-surface">
      <Sidebar />
      <div className="flex-1 flex flex-col overflow-hidden">
        <TopNav isConnected={isConnected} />
        <main className="flex-1 overflow-y-auto p-6">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/timeline" element={<Timeline />} />
            <Route path="/responses" element={<Responses />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </div>
    </div>
  )
}
