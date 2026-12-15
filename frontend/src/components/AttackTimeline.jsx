import React from 'react'
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts'

function CustomTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null
  return (
    <div className="bg-surface-card border border-surface-border rounded-lg px-3 py-2 shadow-lg">
      <p className="text-xs text-slate-400 mb-1">{label}</p>
      <p className="text-sm font-semibold text-white">
        {payload[0].value} failed attempts
      </p>
    </div>
  )
}

export default function AttackTimeline({ data, loading, error }) {
  if (error) {
    return (
      <div className="bg-surface-card border border-surface-border rounded-xl p-6">
        <h3 className="text-sm font-semibold text-white mb-4">Attack Timeline</h3>
        <div className="h-64 flex items-center justify-center">
          <p className="text-sm text-accent-red">Failed to load timeline data</p>
        </div>
      </div>
    )
  }

  const chartData = data?.timeline || []

  return (
    <div className="bg-surface-card border border-surface-border rounded-xl p-6">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-sm font-semibold text-white">Attack Timeline</h3>
        {data?.window && (
          <span className="text-xs text-slate-500 bg-surface-hover px-2 py-1 rounded">
            {data.window}
          </span>
        )}
      </div>

      {loading ? (
        <div className="h-64 flex items-center justify-center">
          <div className="w-6 h-6 border-2 border-accent-blue border-t-transparent rounded-full animate-spin" />
        </div>
      ) : chartData.length === 0 ? (
        <div className="h-64 flex items-center justify-center">
          <p className="text-sm text-slate-500">
            No failed-login events in the selected time range
          </p>
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={264}>
          <BarChart data={chartData} margin={{ top: 5, right: 5, left: -10, bottom: 5 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="#2a3142" vertical={false} />
            <XAxis
              dataKey="timestamp"
              tick={{ fill: '#64748b', fontSize: 11 }}
              tickLine={false}
              axisLine={{ stroke: '#2a3142' }}
            />
            <YAxis
              tick={{ fill: '#64748b', fontSize: 11 }}
              tickLine={false}
              axisLine={false}
              allowDecimals={false}
            />
            <Tooltip content={<CustomTooltip />} cursor={{ fill: 'rgba(42, 49, 66, 0.5)' }} />
            <Bar
              dataKey="failed_attempts"
              fill="#3b82f6"
              radius={[4, 4, 0, 0]}
              maxBarSize={40}
            />
          </BarChart>
        </ResponsiveContainer>
      )}
    </div>
  )
}
