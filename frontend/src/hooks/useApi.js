import { useState, useEffect, useCallback, useMemo, useRef } from 'react'

export const API_BASE = (import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8001').replace(/\/$/, '')

export async function apiRequest(endpoint, options = {}) {
  const response = await fetch(`${API_BASE}${endpoint}`, {
    ...options,
    headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...options.headers },
  })
  const text = await response.text()
  let payload = null
  try { payload = text ? JSON.parse(text) : null } catch { payload = text }
  if (!response.ok) {
    const detail = payload?.detail || payload?.message || response.statusText
    throw new Error(`API ${response.status}: ${detail}`)
  }
  return payload
}

export function useApi(endpoint, refreshInterval = null) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [lastRefreshed, setLastRefreshed] = useState(null)
  const intervalRef = useRef(null)

  const fetchData = useCallback(async () => {
    try {
      setError(null)
      const result = await apiRequest(endpoint)
      setData(result)
      setLastRefreshed(new Date())
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }, [endpoint])

  useEffect(() => {
    fetchData()
    if (refreshInterval) intervalRef.current = setInterval(fetchData, refreshInterval)
    return () => { if (intervalRef.current) clearInterval(intervalRef.current) }
  }, [fetchData, refreshInterval])

  return { data, loading, error, refetch: fetchData, lastRefreshed }
}

export function useHealthCheck() { return useApi('/health', 30000) }
export function useSummary() { return useApi('/api/dashboard/summary', 30000) }
export function useTimeline(span = '24h') {
  const endpoint = useMemo(() => {
    const ranges = { '1h': { earliest: '-60m', span: '5m' }, '24h': { earliest: '-24h', span: '5m' }, '7d': { earliest: '-7d', span: '1h' } }
    const range = ranges[span] || ranges['24h']
    return `/api/dashboard/timeline?${new URLSearchParams({ earliest: range.earliest, latest: 'now', span: range.span })}`
  }, [span])
  return useApi(endpoint)
}
export function useTopTargets() { return useApi('/api/dashboard/top-targets') }
export function useIncidents() { return useApi('/api/incidents/', 15000) }
export function useDistributedIncidents() { return useApi('/api/incidents/distributed', 15000) }
export function useResponses() { return useApi('/api/incidents/responses', 15000) }

export function useDashboardData() {
  const summary = useSummary()
  const timeline = useTimeline()
  const topTargets = useTopTargets()
  const incidents = useIncidents()
  const distributed = useDistributedIncidents()
  const refetchAll = useCallback(() => {
    [summary, timeline, topTargets, incidents, distributed].forEach(item => item.refetch())
  }, [summary.refetch, timeline.refetch, topTargets.refetch, incidents.refetch, distributed.refetch])
  const lastRefreshed = summary.lastRefreshed || incidents.lastRefreshed || distributed.lastRefreshed
  return { summary, timeline, topTargets, incidents, distributed, refetchAll, lastRefreshed }
}
