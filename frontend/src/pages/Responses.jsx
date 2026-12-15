import React, { useCallback, useEffect, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { apiRequest, useResponses } from '../hooks/useApi'

function StateBadge({ status }) {
  const normalized = String(status || 'UNKNOWN').toUpperCase()
  const styles = {
    ACTIVE: 'bg-accent-green/15 text-accent-green',
    EXPIRED: 'bg-slate-700/60 text-slate-300',
    FAILED: 'bg-accent-red/15 text-accent-red',
  }
  return (
    <span className={`rounded-full px-2.5 py-1 text-xs font-semibold ${styles[normalized] || 'bg-accent-amber/15 text-accent-amber'}`}>
      {normalized}
    </span>
  )
}

function date(value) {
  if (!value) return '—'
  const parsed = new Date(value)
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString()
}

function remainingTime(expiresAt, now) {
  if (!expiresAt) return '—'
  const expiry = new Date(expiresAt).getTime()
  if (Number.isNaN(expiry)) return '—'

  const milliseconds = expiry - now
  if (milliseconds <= 0) return 'Expiry check pending'

  const totalSeconds = Math.ceil(milliseconds / 1000)
  const minutes = Math.floor(totalSeconds / 60)
  const seconds = totalSeconds % 60
  return `Expires in ${minutes}m ${String(seconds).padStart(2, '0')}s`
}

function incidentLabel(item) {
  const prefix = String(item.incident_type).toUpperCase() === 'DISTRIBUTED' ? 'D' : 'S'
  return `${prefix}-${item.incident_id}`
}

function getStrikeInfo(item) {
  let details = item.details
  if (typeof details === 'string') {
    try { details = JSON.parse(details) } catch {}
  }
  if (!details) return null
  const strike = details.strike || (details.duration_minutes >= 60 ? 3 : details.duration_minutes >= 15 ? 2 : 1)
  const duration = details.duration_minutes || 5
  return { strike, duration }
}

export default function Responses() {
  const { data, loading, error, refetch } = useResponses()
  const [now, setNow] = useState(Date.now())
  const [expiryError, setExpiryError] = useState('')
  const actions = data?.response_actions || []

  const checkExpiryAndRefresh = useCallback(async () => {
    try {
      await apiRequest('/api/incidents/responses/expire', { method: 'POST' })
      setExpiryError('')
    } catch (err) {
      setExpiryError(`Automatic expiry check failed: ${err.message}`)
    } finally {
      refetch()
    }
  }, [refetch])

  useEffect(() => {
    checkExpiryAndRefresh()

    const expiryTimer = window.setInterval(checkExpiryAndRefresh, 10000)
    const clockTimer = window.setInterval(() => setNow(Date.now()), 1000)

    return () => {
      window.clearInterval(expiryTimer)
      window.clearInterval(clockTimer)
    }
  }, [checkExpiryAndRefresh])

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-3">
        <div>
          <p className="text-sm text-slate-400">Audit history of automated and manual response actions.</p>
          <p className="text-xs text-slate-500 mt-1">Attacker source IPs are blocked on TCP port 22 via Windows Defender Firewall.</p>
        </div>
        <button
          onClick={checkExpiryAndRefresh}
          className="inline-flex items-center gap-2 rounded-lg bg-surface-hover px-3 py-2 text-sm text-slate-200 hover:text-white"
        >
          <RefreshCw className="h-4 w-4" />
          Refresh
        </button>
      </div>

      {expiryError && (
        <p role="alert" className="rounded-lg border border-accent-amber/30 bg-accent-amber/10 p-3 text-sm text-accent-amber">
          {expiryError}
        </p>
      )}

      <section className="rounded-xl border border-surface-border bg-surface-card p-5">
        <div className="mb-4 flex items-center justify-between">
          <h3 className="font-semibold text-white">Response history</h3>
          <span className="text-xs text-slate-500">{data?.total ?? actions.length} records</span>
        </div>

        {loading ? (
          <p className="py-8 text-center text-sm text-slate-400">Loading response history…</p>
        ) : error ? (
          <p className="py-8 text-center text-sm text-accent-red">{error}</p>
        ) : actions.length === 0 ? (
          <p className="py-8 text-center text-sm text-slate-500">No response actions recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-sm">
              <thead>
                <tr className="border-b border-surface-border text-left text-xs text-slate-500">
                  <th className="py-3 pr-3">ID</th>
                  <th className="py-3 pr-3">Incident</th>
                  <th className="py-3 pr-3">Username</th>
                  <th className="py-3 pr-3">Action</th>
                  <th className="py-3 pr-3">Status</th>
                  <th className="py-3 pr-3">Created</th>
                  <th className="py-3">Expires / Remaining</th>
                </tr>
              </thead>
              <tbody>
                {actions.map(item => (
                  <tr key={item.id} className="border-b border-surface-border/50">
                    <td className="py-3 pr-3 font-mono text-slate-400">#{item.id}</td>
                    <td className="py-3 pr-3 text-slate-300">
                      <span className="font-medium">{incidentLabel(item)}</span>
                      <span className="ml-2 text-xs text-slate-500">{item.incident_type}</span>
                    </td>
                    <td className="py-3 pr-3 font-mono text-white">{item.username}</td>
                    <td className="py-3 pr-3 text-xs text-slate-300">
                      <span>{item.action}</span>
                      {getStrikeInfo(item) && (
                        <span className="ml-2 inline-block rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                          Strike {getStrikeInfo(item).strike} ({getStrikeInfo(item).duration}m)
                        </span>
                      )}
                    </td>
                    <td className="py-3 pr-3"><StateBadge status={item.status} /></td>
                    <td className="py-3 pr-3 text-xs text-slate-400">{date(item.created_at)}</td>
                    <td className="py-3 text-xs text-slate-400">
                      <div>{date(item.expires_at)}</div>
                      {String(item.status).toUpperCase() === 'ACTIVE' && (
                        <div className="mt-1 text-accent-amber">{remainingTime(item.expires_at, now)}</div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
