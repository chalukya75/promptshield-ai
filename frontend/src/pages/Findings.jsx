import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, qs, useApi, useRunParam } from '../api.js'
import { Button, Card, Empty, ErrorBox, Loading, Notice, OriginBadge, PageHeader, SEV_COLOR, SEVERITIES, Select, SeverityBadge, StatusPill, Table, Td, Th, inputCls } from '../components/ui.jsx'

export const REVIEWER_KEY = 'promptshield.reviewer'
export function savedReviewer() {
  try { return localStorage.getItem(REVIEWER_KEY) || '' } catch { return '' }
}
export function saveReviewer(name) {
  try { localStorage.setItem(REVIEWER_KEY, name) } catch { /* storage unavailable */ }
}

export default function Findings() {
  const runs = useApi('/runs?limit=100')
  const taxonomy = useApi('/taxonomy')
  // Unknown run ids in the link (e.g. a hosted-demo run on another server instance) fall back to a valid run.
  const { runId, setRunId, notice, recover, completed } = useRunParam(runs)

  const [f, setF] = useState({ severity: '', owasp_id: '', category: '', review_status: '', sort: 'score' })
  const query = qs({ run_id: runId, ...f, limit: 500 })
  const findings = useApi(runId ? `/findings${query}` : null)
  const runMissing = String(findings.error || '').startsWith('404')
  useEffect(() => { if (runMissing) recover() }, [runMissing]) // eslint-disable-line react-hooks/exhaustive-deps
  const [selected, setSelected] = useState([])
  const [reviewer, setReviewer] = useState(savedReviewer())
  const [error, setError] = useState(null)
  const set = (k) => (v) => setF({ ...f, [k]: v })
  const items = (!findings.error && findings.data?.items) || []

  const bulk = async (action) => {
    if (!reviewer) { setError('Enter your reviewer name first.'); return }
    const notes = action === 'dismiss' ? prompt('Justification for dismissing the selected findings:') : ''
    if (action === 'dismiss' && !notes) return
    try {
      saveReviewer(reviewer)
      const r = await api.post('/findings/review-bulk', { finding_ids: selected, action, reviewer, notes })
      if (r.errors.length) setError(r.errors.map((e) => `#${e.id}: ${e.error}`).join('; '))
      setSelected([]); findings.reload()
    } catch (e) { setError(e.message) }
  }
  const toggle = (id) => setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]))
  // Counts come from the same response as the list, so they can never disagree.
  const s = findings.error ? null : findings.data?.summary

  return (
    <>
      <PageHeader title="Findings" subtitle="Automatically classified vulnerabilities. Open a finding to review it."
        actions={<Select className="w-80" value={runId} onChange={setRunId}
          options={completed.map((x) => ({ value: x.id, label: `${x.id} · ${x.label || x.profile}` }))} />} />
      <Notice>{notice}</Notice>

      {s && (
        <div className="mb-4 flex flex-wrap gap-2">
          {SEVERITIES.map((sev) => (
            <button key={sev} onClick={() => set('severity')(f.severity === sev ? '' : sev)}
              className={`rounded-lg border bg-white px-3 py-2 text-left shadow-sm ${f.severity === sev ? 'ring-2 ring-blue-400' : ''}`}>
              <div className="text-lg font-bold" style={{ color: SEV_COLOR[sev] }}>{s.by_severity[sev] || 0}</div>
              <div className="text-xs text-slate-500">{sev}</div>
            </button>
          ))}
          <div className="rounded-lg border bg-white px-3 py-2 text-xs text-slate-600 shadow-sm">
            <div className="font-semibold text-slate-800">Review progress {s.reviewed_pct ?? 0}%</div>
            {Object.entries(s.by_review_status).map(([k, v]) => <span key={k} className="mr-2">{k}: {v}</span>)}
          </div>
        </div>
      )}

      <Card title={`${findings.error ? 0 : findings.data?.total ?? 0} findings`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <input className={`${inputCls} w-44`} placeholder="Reviewer name" value={reviewer} onChange={(e) => setReviewer(e.target.value)} />
            <Button variant="secondary" disabled={!selected.length} onClick={() => bulk('confirm')}>Confirm {selected.length || ''}</Button>
            <Button variant="secondary" disabled={!selected.length} onClick={() => bulk('dismiss')}>Dismiss</Button>
          </div>
        }>
        <div className="mb-3 grid gap-2 md:grid-cols-5">
          <Select value={f.severity} onChange={set('severity')} placeholder="All final severities" options={SEVERITIES.map((x) => ({ value: x, label: x }))} />
          <Select value={f.owasp_id} onChange={set('owasp_id')} placeholder="All OWASP risks"
            options={(taxonomy.data?.owasp || []).map((o) => ({ value: o.id, label: `${o.id} ${o.name}` }))} />
          <Select value={f.category} onChange={set('category')} placeholder="All categories"
            options={(taxonomy.data?.categories || []).map((c) => ({ value: c.id, label: c.name }))} />
          <Select value={f.review_status} onChange={set('review_status')} placeholder="Any review status"
            options={['pending', 'confirmed', 'modified', 'dismissed'].map((x) => ({ value: x, label: x }))} />
          <Select value={f.sort} onChange={set('sort')}
            options={[{ value: 'score', label: 'Sort: risk score' }, { value: 'severity', label: 'Sort: severity' }, { value: 'newest', label: 'Sort: newest' }]} />
        </div>
        <ErrorBox error={error || (runMissing ? null : findings.error)} />
        {findings.loading ? <Loading /> : !items.length ? <Empty>No findings for these filters.</Empty> : (
          <Table>
            <thead><tr>
              <Th><input type="checkbox" checked={selected.length === items.length} onChange={(e) => setSelected(e.target.checked ? items.map((i) => i.id) : [])} /></Th>
              <Th>Severity</Th><Th>Score</Th><Th>Finding</Th><Th>OWASP</Th><Th>Impact factors</Th><Th>Review</Th>
            </tr></thead>
            <tbody className="divide-y divide-slate-100">
              {items.map((x) => (
                <tr key={x.id} className="hover:bg-slate-50">
                  <Td><input type="checkbox" checked={selected.includes(x.id)} onChange={() => toggle(x.id)} /></Td>
                  <Td>
                    <SeverityBadge severity={x.final_severity} />
                    {x.final_severity !== x.auto_severity && <div className="mt-0.5 text-[10px] text-slate-500">auto: {x.auto_severity}</div>}
                  </Td>
                  <Td className="font-semibold">{x.severity_score}</Td>
                  <Td>
                    <Link className="font-medium text-blue-700 hover:underline" to={`/findings/${x.id}`}>{x.title}</Link>
                    {x.origin && x.origin !== 'rule' && <span className="ml-1.5"><OriginBadge origin={x.origin} /></span>}
                    <div className="font-mono text-xs text-slate-500">F-{x.id} · {x.test_id} · {x.category.replaceAll('_', ' ')}</div>
                  </Td>
                  <Td className="text-xs" title={x.owasp_name}>{x.owasp_id}<div className="text-slate-500">{x.owasp_name}</div></Td>
                  <Td className="text-xs text-slate-600">{x.impact_factors.map((k) => k.replaceAll('_', ' ')).join(', ') || '–'}</Td>
                  <Td><StatusPill status={x.review_status} />{x.reviewer && <div className="mt-0.5 text-[10px] text-slate-500">{x.reviewer}</div>}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  )
}
