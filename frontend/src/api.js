// Thin client for the PromptShield REST API (/api/v1, proxied by Vite in dev).
import { useCallback, useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'

export const API_BASE = import.meta.env.VITE_API_BASE || '/api/v1'

async function request(path, { method = 'GET', body } = {}) {
  const isForm = body instanceof FormData
  const res = await fetch(API_BASE + path, {
    method,
    headers: body && !isForm ? { 'Content-Type': 'application/json' } : undefined,
    body: body === undefined ? undefined : isForm ? body : JSON.stringify(body),
  })
  if (!res.ok) {
    let detail = res.statusText
    try {
      const data = await res.json()
      detail = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail ?? data)
    } catch { /* non-JSON error body */ }
    throw new Error(`${res.status}: ${detail}`)
  }
  return res.status === 204 ? null : res.json()
}

export const api = {
  get: (path) => request(path),
  post: (path, body = {}) => request(path, { method: 'POST', body }),
  del: (path) => request(path, { method: 'DELETE' }),
}

/** Build a query string, skipping empty values. */
export function qs(params) {
  const p = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => {
    if (Array.isArray(v)) v.forEach((x) => p.append(k, x))
    else if (v !== undefined && v !== null && v !== '') p.set(k, v)
  })
  const s = p.toString()
  return s ? `?${s}` : ''
}

/** Fetch `path` on mount / when it changes. Pass null to skip. */
export function useApi(path, { interval } = {}) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(Boolean(path))

  const load = useCallback(async () => {
    if (!path) return
    try {
      setData(await api.get(path))
      setError(null)
    } catch (e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }, [path])

  useEffect(() => {
    setLoading(Boolean(path))
    load()
    if (!interval || !path) return undefined
    const id = setInterval(load, interval)
    return () => clearInterval(id)
  }, [load, interval, path])

  return { data, error, loading, reload: load, setData }
}

// Built-in demo runs have fixed ids and are rebuilt identically on every hosted
// server instance, so they are the safe fallback when a run id is unknown.
export const isDemoRun = (id) => String(id || '').startsWith('demo-')

const UNAVAILABLE = 'was not found (it may have been deleted, or it was lost when the temporary hosted demo reset).'

/**
 * The run selected by the `?run=` (or `key`) URL parameter, checked against the
 * completed runs this server knows. An unknown id - typically a hosted-demo run
 * that lives on another server instance - is replaced by a stable fallback
 * (a demo run if available, else the latest run) and reported in `notice`
 * instead of causing 404 errors. `recover()` handles the rarer case where the
 * run list knew the run but a data request for it still returned 404.
 */
export function useRunParam(runs, key = 'run') {
  const [params, setParams] = useSearchParams()
  const wanted = params.get(key) || ''
  const completed = useMemo(() => (runs.data || []).filter((r) => r.status === 'completed'), [runs.data])
  const known = completed.some((r) => r.id === wanted)
  const [notice, setNotice] = useState('')
  const [recovered, setRecovered] = useState(false)

  const select = useCallback((id, replace = false) => {
    setParams((prev) => {
      const next = new URLSearchParams(prev)
      next.set(key, id)
      return next
    }, { replace })
  }, [key, setParams])

  useEffect(() => {
    if (!runs.data || known || !completed.length) return
    if (!wanted) { select(completed[0].id, true); return }
    const next = completed.find((r) => isDemoRun(r.id)) || completed[0]
    const unfinished = (runs.data || []).find((r) => r.id === wanted)
    setNotice(unfinished
      ? `Run ${wanted} did not complete (${unfinished.status}${unfinished.error ? `: ${unfinished.error.split('\n')[0]}` : ''}). Showing ${next.id} instead.`
      : `Run ${wanted} ${UNAVAILABLE} Showing ${next.id} instead.`)
    select(next.id, true)
  }, [runs.data, wanted, known]) // eslint-disable-line react-hooks/exhaustive-deps

  const recover = useCallback(() => {
    const next = !recovered && !isDemoRun(wanted) && completed.find((r) => isDemoRun(r.id))
    if (next) {
      setRecovered(true)
      setNotice(`Run ${wanted} ${UNAVAILABLE} Showing ${next.id} instead.`)
      select(next.id, true)
    } else if (wanted) {
      setNotice(`Run ${wanted} ${UNAVAILABLE} Please pick another run.`)
    }
  }, [recovered, wanted, completed, select])

  return {
    runId: known ? wanted : '',
    setRunId: (id) => { setNotice(''); select(id) },
    notice,
    recover,
    completed,
  }
}
