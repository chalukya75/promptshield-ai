// Thin client for the PromptShield REST API (/api/v1, proxied by Vite in dev).
import { useCallback, useEffect, useState } from 'react'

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
