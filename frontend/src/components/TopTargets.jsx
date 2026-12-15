import React from 'react'

export default function TopTargets({ data, loading, error }) {
  if (error) {
    return (
      <div className="bg-surface-card border border-surface-border rounded-xl p-6">
        <h3 className="text-sm font-semibold text-white mb-1">
          Top Targeted Usernames
        </h3>
        <p className="text-xs text-slate-500 mb-4">
          Failed SSH attempts in the last 60 minutes
        </p>
        <p className="text-sm text-accent-red">Failed to load data</p>
      </div>
    )
  }

  const targets = data?.targets || data || []

  return (
    <div className="bg-surface-card border border-surface-border rounded-xl p-6">
      <div className="mb-4">
        <h3 className="text-sm font-semibold text-white">
          Top Targeted Usernames
        </h3>

        <p className="text-xs text-slate-500 mt-1">
          Last 60 minutes
        </p>
      </div>

      {loading ? (
        <div className="space-y-3">
          {[...Array(5)].map((_, i) => (
            <div key={i} className="h-8 bg-surface-hover rounded animate-pulse" />
          ))}
        </div>
      ) : targets.length === 0 ? (
        <p className="text-sm text-slate-500 py-8 text-center">No target data available</p>
      ) : (
        <div className="space-y-2">
          {/* Header */}
          <div className="grid grid-cols-12 gap-2 text-xs text-slate-500 pb-2 border-b border-surface-border">
            <span className="col-span-1">#</span>
            <span className="col-span-5">Username</span>
            <span className="col-span-3 text-right">Failed Attempts</span>
            <span className="col-span-3 text-right">Unique IPs</span>
          </div>
          {targets.map((target, idx) => {
            const maxCount = targets[0]?.failed_attempts ?? 1
            const count = target.failed_attempts ?? 0
            const pct = (count / maxCount) * 100

            return (
              <div
                key={target.username || idx}
                className="grid grid-cols-12 gap-2 items-center text-sm py-2 relative"
              >
                {/* Background bar */}
                <div
                  className="absolute inset-y-0 left-0 bg-accent-blue/5 rounded"
                  style={{ width: `${pct}%` }}
                />
                <span className="col-span-1 text-slate-500 relative z-10">{idx + 1}</span>
                <span className="col-span-5 text-white font-medium font-mono relative z-10">
                  {target.username}
                </span>
                <span className="col-span-3 text-right text-slate-300 relative z-10">
                  {count.toLocaleString()}
                </span>
                <span className="col-span-3 text-right text-slate-400 relative z-10">
                  {target.unique_source_ips ?? '—'}
                </span>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
