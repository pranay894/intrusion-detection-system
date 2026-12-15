import React, { useState } from 'react'
import { Activity, Users, RefreshCw, ScanSearch, Copy, Check } from 'lucide-react'
import KpiCards from '../components/KpiCards'
import AttackTimeline from '../components/AttackTimeline'
import TopTargets from '../components/TopTargets'
import IncidentTable from '../components/IncidentTable'
import { apiRequest, useDashboardData } from '../hooks/useApi'

function Metric({ label, value, icon: Icon, tone = 'text-accent-blue' }) {
  return <div className="rounded-xl border border-surface-border bg-surface-card p-4"><div className="flex items-center justify-between"><p className="text-xs text-slate-500">{label}</p><Icon className={`h-4 w-4 ${tone}`} /></div><p className="mt-2 text-2xl font-bold text-white">{value ?? '—'}</p></div>
}

export default function Dashboard() {
  const { summary, timeline, topTargets, incidents, distributed, refetchAll } = useDashboardData()
  const [busy, setBusy] = useState('')
  const [notice, setNotice] = useState(null)
  const [actionError, setActionError] = useState('')
  const [copiedResult, setCopiedResult] = useState(false)
  const [copyError, setCopyError] = useState('')
  const distributedRows = Array.isArray(distributed.data) ? distributed.data : distributed.data?.incidents || []

  async function copyResult() {
    if (!notice?.result) return
    const text = JSON.stringify(notice.result, null, 2)
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text)
      } else {
        const textArea = document.createElement('textarea')
        textArea.value = text
        textArea.setAttribute('readonly', '')
        textArea.style.position = 'fixed'
        textArea.style.opacity = '0'
        document.body.appendChild(textArea)
        textArea.select()
        const copied = document.execCommand('copy')
        document.body.removeChild(textArea)
        if (!copied) throw new Error('Clipboard copy was blocked')
      }
      setCopiedResult(true)
      setCopyError('')
      window.setTimeout(() => setCopiedResult(false), 1800)
    } catch {
      setCopyError('Could not access the clipboard. You can still select and copy the JSON manually.')
    }
  }

  async function runDetectionScan() {
    setBusy('scan')
    setNotice(null)
    setActionError('')
    try {
      const result = await apiRequest('/api/detection/scan', { method: 'POST' })
      setNotice({ result })
      setCopiedResult(false)
      setCopyError('')
      refetchAll()
    } catch (err) {
      setActionError(err.message)
    } finally {
      setBusy('')
    }
  }

  return <div className="space-y-6">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div>
        <p className="text-sm text-slate-400">Security monitoring and SSH brute-force detection.</p>
        <p className="mt-0.5 text-xs text-slate-500">Live authentication telemetry analyzed via Splunk Enterprise.</p>
      </div>
      <div className="flex gap-2">
        <button disabled={!!busy} onClick={runDetectionScan} className="inline-flex items-center gap-2 rounded border border-slate-600 bg-slate-800 px-3.5 py-1.5 text-sm font-medium text-slate-100 hover:bg-slate-700 disabled:opacity-50">
          <ScanSearch className="h-4 w-4 text-slate-400" />
          {busy === 'scan' ? 'Scanning…' : 'Run detection'}
        </button>
        <button onClick={refetchAll} className="rounded border border-surface-border bg-surface-card p-2 text-slate-400 hover:text-white hover:bg-surface-hover" title="Refresh dashboard">
          <RefreshCw className="h-4 w-4" />
        </button>
      </div>
    </div>
    {actionError && <div className="rounded-lg border border-accent-red/30 bg-accent-red/10 p-3 text-sm text-accent-red">{actionError}</div>}
    {notice && <div className="rounded-lg border border-accent-green/30 bg-accent-green/10 p-3 text-sm text-accent-green"><div className="flex flex-wrap items-center justify-between gap-2"><p className="font-semibold">Detection scan completed</p><button type="button" onClick={copyResult} className="inline-flex items-center gap-2 rounded-md border border-accent-green/30 bg-surface-card px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-surface-hover focus:outline-none focus:ring-2 focus:ring-accent-green/50" title="Copy complete result JSON"><span>{copiedResult ? 'Copied!' : 'Copy result'}</span>{copiedResult ? <Check className="h-3.5 w-3.5 text-accent-green" /> : <Copy className="h-3.5 w-3.5" />}</button></div><pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap break-words text-xs text-slate-300">{JSON.stringify(notice.result, null, 2)}</pre>{copyError && <p role="alert" className="mt-2 text-xs text-accent-amber">{copyError}</p>}</div>}
    <KpiCards data={summary.data} loading={summary.loading} error={summary.error} />
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
      <Metric label="Live distributed incidents" value={distributed.loading ? '…' : distributedRows.length} icon={Users} tone="text-slate-400" />
      <Metric label="Live distributed failed attempts" value={distributedRows.reduce((sum, item) => sum + Number(item.failed_attempts || 0), 0)} icon={Activity} tone="text-slate-400" />
    </div>
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-3"><div className="lg:col-span-2"><AttackTimeline data={timeline.data} loading={timeline.loading} error={timeline.error} /></div><div><TopTargets data={topTargets.data} loading={topTargets.loading} error={topTargets.error} /></div></div>
    <IncidentTable data={incidents.data} distributed={distributedRows} loading={incidents.loading || distributed.loading} error={incidents.error || distributed.error} limit={12} />
  </div>
}
