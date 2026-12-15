import React, { useState } from 'react'
import AttackTimeline from '../components/AttackTimeline'
import { useTimeline } from '../hooks/useApi'

const TIME_WINDOWS = [
  { label: 'Last hour', value: '1h' },
  { label: 'Last 24 hours', value: '24h' },
  { label: 'Last 7 days', value: '7d' },
]

export default function Timeline() {
  const [span, setSpan] = useState('24h')
  const { data, loading, error } = useTimeline(span)

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-400">
          Failed SSH login attempts over time.
        </p>
        <div className="flex gap-1">
          {TIME_WINDOWS.map((tw) => (
            <button
              key={tw.value}
              onClick={() => setSpan(tw.value)}
              className={`px-3 py-1.5 text-xs rounded-lg font-medium transition-colors ${
                span === tw.value
                  ? 'bg-accent-blue/15 text-accent-blue'
                  : 'text-slate-400 hover:text-white hover:bg-surface-hover'
              }`}
            >
              {tw.label}
            </button>
          ))}
        </div>
      </div>

      <AttackTimeline data={data} loading={loading} error={error} />
    </div>
  )
}
