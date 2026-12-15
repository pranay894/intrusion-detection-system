import React from 'react'
import {
  AlertTriangle,
  ShieldAlert,
  KeyRound,
  Plus,
  CheckCircle,
  Clock3,
} from 'lucide-react'


const cardConfig = [
  {
    key: 'total_all_incidents',
    fallbackKey: 'total_incidents',
    label: 'Total Incidents',
    icon: AlertTriangle,
    color: 'text-slate-300',
    bgColor: 'bg-slate-800 border border-slate-700',
  },
  {
    key: 'total_all_high_severity',
    fallbackKey: 'high_severity',
    label: 'High Severity',
    icon: ShieldAlert,
    color: 'text-red-400',
    bgColor: 'bg-red-950/40 border border-red-900/50',
  },
  {
    key: 'total_all_failed_attempts',
    fallbackKey: 'total_recorded_failed_attempts',
    label: 'Recorded Attempts',
    icon: KeyRound,
    color: 'text-amber-400',
    bgColor: 'bg-amber-950/30 border border-amber-900/40',
  },
  {
    key: 'total_all_new_incidents',
    fallbackKey: 'new_incidents',
    label: 'New Incidents',
    icon: Plus,
    color: 'text-blue-400',
    bgColor: 'bg-blue-950/30 border border-blue-900/40',
  },
  {
    key: 'total_all_resolved_incidents',
    fallbackKey: 'resolved_incidents',
    label: 'Resolved',
    icon: CheckCircle,
    color: 'text-emerald-400',
    bgColor: 'bg-emerald-950/30 border border-emerald-900/40',
  },
  {
    key: 'total_all_investigating_incidents',
    label: 'Investigating',
    icon: Clock3,
    color: 'text-slate-400',
    bgColor: 'bg-slate-800/80 border border-slate-700',
  },
]

export default function KpiCards({ data, loading, error }) {
  if (error) {
    return (
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        {cardConfig.map((c) => (
          <div key={c.key} className="bg-surface-card border border-surface-border rounded-xl p-4">
            <p className="text-xs text-accent-red">Failed to load</p>
          </div>
        ))}
      </div>
    )
  }

  return (
    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-3 xl:grid-cols-6 gap-4">
      {cardConfig.map(({ key, fallbackKey, label, icon: Icon, color, bgColor }) => {
        const value = loading ? '—' : (data?.[key] ?? (fallbackKey ? data?.[fallbackKey] : undefined) ?? '—')
        return (
          <div
            key={key}
            className="bg-surface-card border border-surface-border rounded-xl p-4 flex items-center gap-4"
          >
            <div className={`w-10 h-10 rounded-lg ${bgColor} flex items-center justify-center shrink-0`}>
              <Icon className={`w-5 h-5 ${color}`} />
            </div>
            <div>
              <p className="text-2xl font-bold text-white leading-none">
                {loading ? (
                  <span className="inline-block w-8 h-6 bg-surface-hover rounded animate-pulse" />
                ) : (
                  value
                )}
              </p>
              <p className="text-xs text-slate-500 mt-1">{label}</p>
            </div>
          </div>
        )
      })}
    </div>
  )
}
