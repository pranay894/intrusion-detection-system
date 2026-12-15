import React, { useEffect, useState } from 'react'
import { X, Loader2 } from 'lucide-react'

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8001').replace(/\/$/, '')

function DetailRow({ label, value, mono }) {
  return (
    <div className="flex justify-between gap-4 py-2 border-b border-surface-border/50">
      <span className="text-sm text-slate-400">{label}</span>
      <span className={`text-right text-sm text-white ${mono ? 'font-mono' : ''}`}>
        {value ?? '—'}
      </span>
    </div>
  )
}

function formatDate(dateStr) {
  if (!dateStr) return '—'
  try {
    const d = new Date(dateStr)
    return Number.isNaN(d.getTime()) ? dateStr : d.toLocaleString()
  } catch {
    return dateStr
  }
}

export default function IncidentDetail({ incident, onClose, onUpdated }) {
  const [currentIncident, setCurrentIncident] = useState(incident)
  const [selectedStatus, setSelectedStatus] = useState(incident?.status || 'NEW')
  const [savingStatus, setSavingStatus] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [responseLoading, setResponseLoading] = useState(false)
  const [responseError, setResponseError] = useState('')
  const [responseSuccess, setResponseSuccess] = useState('')

  useEffect(() => {
    setCurrentIncident(incident)
    setSelectedStatus(incident?.status || 'NEW')
    setError('')
    setSuccess('')
    setResponseError('')
    setResponseSuccess('')
  }, [incident])

  if (!currentIncident) return null

  const distributed = currentIncident.incident_type === 'DISTRIBUTED'
  const sourceIps = Array.isArray(currentIncident.source_ips) ? currentIncident.source_ips : []
  const incidentId = currentIncident.id

  async function updateStatus() {
    if (selectedStatus === currentIncident.status) return

    setSavingStatus(true)
    setError('')
    setSuccess('')

    const endpoint = distributed
      ? `/api/incidents/distributed/${incidentId}/status`
      : `/api/incidents/${incidentId}/status`

    try {
      const response = await fetch(`${API_BASE_URL}${endpoint}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: selectedStatus }),
      })

      const result = await response.json().catch(() => ({}))
      if (!response.ok) {
        throw new Error(result.detail || result.message || 'Unable to update incident status.')
      }

      const updatedIncident = { ...currentIncident, status: result.status || selectedStatus }
      setCurrentIncident(updatedIncident)
      setSelectedStatus(updatedIncident.status)
      setSuccess('Incident status updated successfully.')
      onUpdated?.(updatedIncident)
    } catch (err) {
      setError(err.message || 'Unable to update incident status.')
    } finally {
      setSavingStatus(false)
    }
  }


  async function simulateResponse() {
    setResponseLoading(true)
    setResponseError('')
    setResponseSuccess('')
    const endpoint = distributed
      ? `${API_BASE_URL}/api/incidents/distributed/${incidentId}/simulate-response`
      : `${API_BASE_URL}/api/incidents/${incidentId}/simulate-response`
    try {
      const response = await fetch(endpoint, { method: 'POST' })
      const result = await response.json().catch(() => ({}))
      if (!response.ok) {
        throw new Error(result.detail || result.message || 'Unable to execute firewall response.')
      }
      const msg = result.message || `Firewall block recorded (Response #${result.response_id}).`
      setResponseSuccess(msg)
    } catch (err) {
      setResponseError(err.message || 'Unable to execute firewall response.')
    } finally {
      setResponseLoading(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
      <div className="bg-surface-card border border-surface-border rounded-xl w-full max-w-lg max-h-[85vh] overflow-y-auto shadow-2xl">
        <div className="flex items-center justify-between p-5 border-b border-surface-border">
          <div>
            <h3 className="text-base font-semibold text-white">
              Incident Details
              <span className="ml-2 text-sm text-slate-500 font-mono font-normal">
                {distributed ? 'D' : 'S'}-{currentIncident.id ?? ''}
              </span>
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              {distributed ? 'Distributed incident' : 'Standard incident'}
            </p>
          </div>
          <button onClick={onClose} aria-label="Close incident details" className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-surface-hover transition-colors">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-0">
          {!distributed && <DetailRow label="Source IP" value={currentIncident.source_ip || currentIncident.src_ip} mono />}
          {distributed && <DetailRow label="Unique Source IPs" value={currentIncident.unique_source_ips ?? sourceIps.length} />}
          <DetailRow 
            label="Username" 
            value={
              <span>
                {currentIncident.username || currentIncident.target_username}
                {['root', 'guest', 'support', 'pi', 'oracle', 'ftp'].includes(String(currentIncident.username || currentIncident.target_username || '').toLowerCase()) && (
                  <span className="ml-2 rounded border border-red-800 bg-red-950/60 px-1.5 py-0.5 text-[10px] font-sans font-medium text-red-300">
                    CANARY DECOY
                  </span>
                )}
              </span>
            } 
            mono 
          />
          <DetailRow label="Failed Attempts" value={currentIncident.failed_attempts ?? currentIncident.attempt_count} />
          <DetailRow label="Severity" value={currentIncident.severity} />
          <DetailRow label="Status" value={currentIncident.status} />
          <DetailRow label="First Seen" value={formatDate(currentIncident.first_seen)} />
          <DetailRow label="Last Seen" value={formatDate(currentIncident.last_seen)} />

          {distributed && sourceIps.length > 0 && (
            <div className="py-3 border-b border-surface-border/50">
              <p className="text-sm text-slate-400 mb-2">Source IP addresses</p>
              <div className="flex flex-wrap gap-2">
                {sourceIps.map(ip => (
                  <span key={ip} className="rounded bg-surface-hover px-2 py-1 font-mono text-xs text-slate-200">{ip}</span>
                ))}
              </div>
            </div>
          )}

          {currentIncident.description && (
            <div className="pt-3">
              <p className="text-sm text-slate-400 mb-1">Description</p>
              <p className="text-sm text-slate-300">{currentIncident.description}</p>
            </div>
          )}
        </div>

        <div className="px-5 pb-5 space-y-4">
          <div className="rounded-lg border border-surface-border p-3 space-y-3">
            <h4 className="text-sm font-semibold text-white">Update incident status</h4>
            <div className="flex flex-col sm:flex-row gap-2">
              <select
                value={selectedStatus}
                onChange={event => setSelectedStatus(event.target.value)}
                disabled={savingStatus}
                className="min-w-0 flex-1 rounded-lg border border-surface-border bg-surface-hover px-3 py-2 text-sm text-white outline-none focus:border-accent-blue"
              >
                <option value="NEW">NEW</option>
                <option value="INVESTIGATING">INVESTIGATING</option>
                <option value="RESOLVED">RESOLVED</option>
              </select>
              <button
                onClick={updateStatus}
                disabled={savingStatus || selectedStatus === currentIncident.status}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-accent-blue px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {savingStatus && <Loader2 className="h-4 w-4 animate-spin" />}
                {savingStatus ? 'Saving...' : 'Save Status'}
              </button>
            </div>
          </div>


          {currentIncident.severity === 'HIGH' && currentIncident.status !== 'RESOLVED' && (
            <div className="rounded-lg border border-surface-border p-3 space-y-3">
              <h4 className="text-sm font-semibold text-white">Automated / Manual Response</h4>
              <p className="text-xs text-slate-400">
                Enforces a temporary inbound block on TCP port 22 via Windows Defender Firewall.
              </p>
              <button
                onClick={simulateResponse}
                disabled={responseLoading}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-accent-amber/15 px-4 py-2 text-sm font-medium text-accent-amber hover:bg-accent-amber/20 disabled:opacity-50"
              >
                {responseLoading && <Loader2 className="h-4 w-4 animate-spin" />}
                {responseLoading ? 'Enforcing...' : 'Enforce Firewall Block'}
              </button>
              {responseError && <p role="alert" className="text-sm text-accent-red">{responseError}</p>}
              {responseSuccess && <p role="status" className="text-sm text-accent-green">{responseSuccess}</p>}
            </div>
          )}

          {error && <p role="alert" className="text-sm text-accent-red">{error}</p>}
          {success && <p role="status" className="text-sm text-accent-green">{success}</p>}
        </div>

        <div className="p-5 border-t border-surface-border flex justify-end">
          <button onClick={onClose} className="px-4 py-2 text-sm rounded-lg bg-surface-hover text-slate-300 hover:text-white transition-colors">
            Close
          </button>
        </div>
      </div>
    </div>
  )
}
