import React, { useMemo, useState } from 'react'
import { Search, X } from 'lucide-react'
import IncidentDetail from './IncidentDetail'

const CANARY_LIST = ['root', 'guest', 'support', 'pi', 'oracle', 'ftp']
function isCanary(username) {
  return CANARY_LIST.includes(String(username || '').toLowerCase())
}

function SeverityBadge({ severity }) {
  const s = (severity || '').toLowerCase()
  const styles = {
    critical: 'bg-severity-critical/15 text-severity-critical',
    high: 'bg-severity-high/15 text-severity-high',
    medium: 'bg-severity-medium/15 text-severity-medium',
    low: 'bg-severity-low/15 text-severity-low',
  }
  return <span className={`inline-block px-2 py-0.5 rounded text-xs font-medium ${styles[s] || 'bg-surface-hover text-slate-400'}`}>{severity || 'Unknown'}</span>
}

function StatusBadge({ status }) {
  const s = (status || '').toLowerCase()
  const styles = {
    new: 'bg-accent-blue/15 text-accent-blue',
    active: 'bg-accent-amber/15 text-accent-amber',
    investigating: 'bg-severity-high/15 text-severity-high',
    resolved: 'bg-accent-green/15 text-accent-green',
    closed: 'bg-surface-hover text-slate-400',
  }
  return <span className={`inline-block px-2 py-0.5 rounded text-xs font-medium ${styles[s] || 'bg-surface-hover text-slate-400'}`}>{status || 'Unknown'}</span>
}

function TypeBadge({ type }) {
  const distributed = type === 'DISTRIBUTED'
  return <span className={`inline-block rounded px-2 py-0.5 text-xs font-medium ${distributed ? 'bg-accent-amber/15 text-accent-amber' : 'bg-accent-blue/15 text-accent-blue'}`}>{distributed ? 'DISTRIBUTED' : 'STANDARD'}</span>
}

function formatDate(dateStr) {
  if (!dateStr) return '—'
  try {
    const d = new Date(dateStr)
    return Number.isNaN(d.getTime()) ? dateStr : d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
  } catch {
    return dateStr
  }
}

function getSourceIps(incident) {
  if (Array.isArray(incident.source_ips)) return incident.source_ips
  if (typeof incident.source_ips === 'string') {
    try {
      const parsed = JSON.parse(incident.source_ips)
      if (Array.isArray(parsed)) return parsed
    } catch {
      return incident.source_ips.split(',').map(ip => ip.trim()).filter(Boolean)
    }
  }
  const singleIp = incident.source_ip || incident.src_ip
  return singleIp ? [singleIp] : []
}

function FilterSelect({ label, value, onChange, options }) {
  return (
    <label className="flex min-w-[135px] flex-1 flex-col gap-1.5">
      <span className="text-xs font-medium text-slate-500">{label}</span>
      <select
        value={value}
        onChange={event => onChange(event.target.value)}
        className="w-full rounded-lg border border-surface-border bg-surface-hover px-3 py-2 text-sm text-slate-200 outline-none transition focus:border-accent-blue"
      >
        {options.map(option => (
          <option key={option.value} value={option.value}>{option.label}</option>
        ))}
      </select>
    </label>
  )
}

export default function IncidentTable({ data, distributed = [], loading, error, limit, onRefresh }) {
  const [selectedIncident, setSelectedIncident] = useState(null)
  const [incidentOverrides, setIncidentOverrides] = useState({})
  const [searchTerm, setSearchTerm] = useState('')
  const [typeFilter, setTypeFilter] = useState('ALL')
  const [severityFilter, setSeverityFilter] = useState('ALL')
  const [statusFilter, setStatusFilter] = useState('ALL')

  const standardIncidents = Array.isArray(data) ? data : data?.incidents || []
  const distributedIncidents = Array.isArray(distributed) ? distributed : []

  const allIncidents = useMemo(() => [
    ...standardIncidents.map(item => ({ ...item, incident_type: 'STANDARD' })),
    ...distributedIncidents.map(item => ({ ...item, incident_type: 'DISTRIBUTED' })),
  ].map(item => ({
    ...item,
    ...(incidentOverrides[`${item.incident_type}-${item.id}`] || {}),
  })).sort((a, b) => {
    const aTime = new Date(a.last_seen || a.first_seen || 0).getTime() || 0
    const bTime = new Date(b.last_seen || b.first_seen || 0).getTime() || 0
    return bTime - aTime
  }), [data, distributed, incidentOverrides])

  const filteredIncidents = useMemo(() => {
    const query = searchTerm.trim().toLowerCase()

    return allIncidents.filter(incident => {
      const typeMatches = typeFilter === 'ALL' || incident.incident_type === typeFilter
      const severityMatches = severityFilter === 'ALL' ||
        String(incident.severity || '').toUpperCase() === severityFilter
      const statusMatches = statusFilter === 'ALL' ||
        String(incident.status || '').toUpperCase() === statusFilter

      const ips = getSourceIps(incident)
      const displayId = `${incident.incident_type === 'DISTRIBUTED' ? 'D' : 'S'}-${incident.id ?? ''}`
      const searchableText = [
        displayId,
        incident.id,
        incident.username,
        incident.target_username,
        incident.incident_type,
        incident.severity,
        incident.status,
        incident.simulation_id,
        ...ips,
      ].filter(Boolean).join(' ').toLowerCase()

      return typeMatches && severityMatches && statusMatches &&
        (!query || searchableText.includes(query))
    })
  }, [allIncidents, searchTerm, typeFilter, severityFilter, statusFilter])

  const displayedIncidents = limit ? filteredIncidents.slice(0, limit) : filteredIncidents
  const hasActiveFilters = Boolean(searchTerm.trim()) ||
    typeFilter !== 'ALL' || severityFilter !== 'ALL' || statusFilter !== 'ALL'

  function clearFilters() {
    setSearchTerm('')
    setTypeFilter('ALL')
    setSeverityFilter('ALL')
    setStatusFilter('ALL')
  }

  function handleIncidentUpdated(updatedIncident) {
    if (updatedIncident?.id != null && updatedIncident?.incident_type) {
      const key = `${updatedIncident.incident_type}-${updatedIncident.id}`
      if (updatedIncident.status) {
        setIncidentOverrides(previous => ({
          ...previous,
          [key]: { ...(previous[key] || {}), status: updatedIncident.status },
        }))
      }
      setSelectedIncident(previous => previous ? { ...previous, ...updatedIncident } : previous)
    }
    onRefresh?.()
  }

  if (error) {
    return (
      <div className="rounded-xl border border-surface-border bg-surface-card p-6">
        <h3 className="mb-4 text-sm font-semibold text-white">Recent Incidents</h3>
        <p className="text-sm text-accent-red">Failed to load incidents: {error}</p>
      </div>
    )
  }

  return (
    <>
      <div className="rounded-xl border border-surface-border bg-surface-card p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-white">
            Recent Incidents
            {!loading && (
              <span className="ml-2 text-xs font-normal text-slate-500">
                ({allIncidents.length} total · {standardIncidents.length} standard · {distributedIncidents.length} distributed)
              </span>
            )}
          </h3>
          {hasActiveFilters && (
            <button
              type="button"
              onClick={clearFilters}
              className="inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-xs text-slate-400 transition hover:bg-surface-hover hover:text-white"
            >
              <X className="h-3.5 w-3.5" />
              Clear filters
            </button>
          )}
        </div>

        <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <label className="flex min-w-0 flex-col gap-1.5 sm:col-span-2 xl:col-span-1">
            <span className="text-xs font-medium text-slate-500">Search incidents</span>
            <div className="flex items-center gap-2 rounded-lg border border-surface-border bg-surface-hover px-3 py-2 focus-within:border-accent-blue">
              <Search className="h-4 w-4 shrink-0 text-slate-500" />
              <input
                value={searchTerm}
                onChange={event => setSearchTerm(event.target.value)}
                placeholder="ID, username, source IP…"
                className="min-w-0 w-full bg-transparent text-sm text-slate-200 outline-none placeholder:text-slate-500"
              />
            </div>
          </label>

          <FilterSelect
            label="Incident type"
            value={typeFilter}
            onChange={setTypeFilter}
            options={[
              { value: 'ALL', label: 'All types' },
              { value: 'STANDARD', label: 'Standard' },
              { value: 'DISTRIBUTED', label: 'Distributed' },
            ]}
          />
          <FilterSelect
            label="Severity"
            value={severityFilter}
            onChange={setSeverityFilter}
            options={[
              { value: 'ALL', label: 'All severities' },
              { value: 'HIGH', label: 'High' },
              { value: 'MEDIUM', label: 'Medium' },
              { value: 'LOW', label: 'Low' },
              { value: 'CRITICAL', label: 'Critical' },
            ]}
          />
          <FilterSelect
            label="Status"
            value={statusFilter}
            onChange={setStatusFilter}
            options={[
              { value: 'ALL', label: 'All statuses' },
              { value: 'NEW', label: 'New' },
              { value: 'INVESTIGATING', label: 'Investigating' },
              { value: 'RESOLVED', label: 'Resolved' },
            ]}
          />
        </div>

        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs text-slate-500">
            Showing {displayedIncidents.length} of {filteredIncidents.length} matching incidents
            {hasActiveFilters ? ` · ${allIncidents.length} total records` : ''}
          </p>
          {limit && filteredIncidents.length > limit && (
            <p className="text-xs text-slate-500">Showing the {limit} most recent matches</p>
          )}
        </div>

        {loading ? (
          <div className="space-y-3">
            {[...Array(5)].map((_, i) => <div key={i} className="h-12 animate-pulse rounded bg-surface-hover" />)}
          </div>
        ) : displayedIncidents.length === 0 ? (
          <div className="py-10 text-center">
            <p className="text-sm text-slate-300">No incidents match these filters.</p>
            <button type="button" onClick={clearFilters} className="mt-2 text-xs text-accent-blue hover:underline">
              Clear filters
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-surface-border text-xs text-slate-500">
                  <th className="px-2 py-3 text-left font-medium">ID</th>
                  <th className="px-2 py-3 text-left font-medium">Type</th>
                  <th className="px-2 py-3 text-left font-medium">Source IP(s)</th>
                  <th className="px-2 py-3 text-left font-medium">Username</th>
                  <th className="px-2 py-3 text-right font-medium">Attempts</th>
                  <th className="px-2 py-3 text-left font-medium">Severity</th>
                  <th className="px-2 py-3 text-left font-medium">Status</th>
                  <th className="px-2 py-3 text-left font-medium">First Seen</th>
                  <th className="px-2 py-3 text-left font-medium">Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {displayedIncidents.map((incident, idx) => {
                  const ips = getSourceIps(incident)
                  const sourceLabel = incident.incident_type === 'DISTRIBUTED'
                    ? `${incident.unique_source_ips ?? ips.length} source IPs`
                    : ips[0] || '—'

                  return (
                    <tr
                      key={`${incident.incident_type}-${incident.id ?? idx}`}
                      onClick={() => setSelectedIncident(incident)}
                      className="cursor-pointer border-b border-surface-border/50 transition-colors hover:bg-surface-hover/50"
                    >
                      <td className="px-2 py-3 font-mono text-xs text-slate-400">
                        {incident.incident_type === 'DISTRIBUTED' ? 'D' : 'S'}-{incident.id ?? idx + 1}
                      </td>
                      <td className="px-2 py-3"><TypeBadge type={incident.incident_type} /></td>
                      <td className="px-2 py-3 font-mono text-white">{sourceLabel}</td>
                      <td className="px-2 py-3 font-mono text-slate-300">
                        {incident.username || incident.target_username || '—'}
                        {isCanary(incident.username || incident.target_username) && (
                          <span className="ml-2 inline-block rounded border border-red-800 bg-red-950/60 px-1.5 py-0.5 text-[10px] font-sans font-medium text-red-300">
                            CANARY
                          </span>
                        )}
                      </td>
                      <td className="px-2 py-3 text-right font-medium text-white">{incident.failed_attempts ?? incident.attempt_count ?? '—'}</td>
                      <td className="px-2 py-3"><SeverityBadge severity={incident.severity} /></td>
                      <td className="px-2 py-3"><StatusBadge status={incident.status} /></td>
                      <td className="px-2 py-3 text-xs text-slate-400">{formatDate(incident.first_seen)}</td>
                      <td className="px-2 py-3 text-xs text-slate-400">{formatDate(incident.last_seen)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selectedIncident && (
        <IncidentDetail
          incident={selectedIncident}
          onClose={() => setSelectedIncident(null)}
          onUpdated={handleIncidentUpdated}
        />
      )}
    </>
  )
}
