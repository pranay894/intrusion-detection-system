
import React from 'react'
import IncidentTable from '../components/IncidentTable'
import { useIncidents, useDistributedIncidents } from '../hooks/useApi'

export default function Incidents() {
  const standard = useIncidents()
  const distributed = useDistributedIncidents()

  const distributedRows = Array.isArray(distributed.data)
    ? distributed.data
    : distributed.data?.incidents || []

  return (
    <div className="space-y-6">
      <p className="text-sm text-slate-400">
        Review individual-source and coordinated multi-source SSH brute-force incidents.
      </p>

      <IncidentTable
        data={standard.data}
        distributed={distributedRows}
        loading={standard.loading || distributed.loading}
        error={standard.error || distributed.error}
      />
    </div>
  )
}
