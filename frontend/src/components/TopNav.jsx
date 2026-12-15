import React, { useState } from 'react'
import { useLocation } from 'react-router-dom'
import { RefreshCw } from 'lucide-react'

const pageTitles = {
  '/': 'Dashboard Overview',
  '/incidents': 'Incident Management',
  '/timeline': 'Attack Timeline',
  '/responses': 'Response History',
}

export default function TopNav({ isConnected, lastRefreshed, onRefresh }) {
  const location = useLocation()
  const title = pageTitles[location.pathname] || 'Dashboard'
  const [spinning, setSpinning] = useState(false)

  const handleRefresh = () => {
    if (onRefresh) {
      setSpinning(true)
      onRefresh()
      setTimeout(() => setSpinning(false), 800)
    }
  }

  const formatTime = (date) => {
    if (!date) return '—'
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  }

  return (
    <header className="h-14 bg-surface-card border-b border-surface-border flex items-center justify-between px-6">
      <h2 className="text-lg font-semibold text-white">{title}</h2>

      <div className="flex items-center gap-5">
        {/* Connection status */}
        <div className="flex items-center gap-2 text-sm">
          <span
            className={`w-2 h-2 rounded-full ${
              isConnected ? 'bg-accent-green' : 'bg-accent-red'
            }`}
          />
          <span className={isConnected ? 'text-accent-green' : 'text-accent-red'}>
            {isConnected ? 'Connected' : 'Disconnected'}
          </span>
        </div>

        {/* Last refreshed */}
        {lastRefreshed && (
          <span className="text-xs text-slate-500">
            Last updated: {formatTime(lastRefreshed)}
          </span>
        )}

        {/* Refresh button */}
        <button
          onClick={handleRefresh}
          className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-surface-hover transition-colors"
          title="Refresh data"
        >
          <RefreshCw className={`w-4 h-4 ${spinning ? 'animate-spin' : ''}`} />
        </button>
      </div>
    </header>
  )
}
