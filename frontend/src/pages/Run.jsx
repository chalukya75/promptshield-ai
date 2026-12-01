import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, useApi } from '../api.js'
import { Button, Card, ErrorBox, Field, Notice, PROFILES, PageHeader, ProgressBar, ReadinessBadge, Select, SeverityBadge, StatusPill, Table, Td, Th, fmtDate, inputCls } from '../components/ui.jsx'

function LiveRun({ runId, snapshot, onFinished, onClear }) {
  const active = (s) => s === 'queued' || s === 'running'
  const [status, setStatus] = useState(snapshot?.status || 'queued')
  // A run unknown to the server instance that answered (deleted, or - on the hosted demo without a
  // shared database - kept by another instance): stop polling. If the start request already returned
  // the finished run (hosted demo), keep showing that instead of an error.
  const [missing, setMissing] = useState(false)
  const poll = active(status) && !missing
  const run = useApi(`/runs/${runId}`, { interval: poll ? 1000 : 0 })
  const results = useApi(`/runs/${runId}/results`, { interval: poll ? 1500 : 0 })
  useEffect(() => { if (String(run.error || '').startsWith('404')) setMissing(true) }, [run.error])
  const r = run.data || snapshot
  const resultRows = results.data || snapshot?.results
  const gone = missing && !snapshot

  useEffect(() => {
    if (!r) return
    if (r.status !== status) {
      setStatus(r.status)
      if (!active(r.status)) { results.reload(); onFinished?.() }
    }
  }, [r, status]) // eslint-disable-line react-hooks/exhaustive-deps

  if (gone) {
    return (
      <Card title="Run not available">
        <Notice action={<Button variant="secondary" onClick={onClear}>Clear selection</Button>}>
          Run <span className="font-mono">{runId}</span> was not found (it may have been deleted, or it was lost when the temporary hosted demo reset).
          Start a new run or pick one below.
        </Notice>
      </Card>
    )
  }
  if (!r) return null
  const done = !active(r.status)
  return (
    <Card title={<>Run <span className="font-mono">{r.id}</span> · {r.label || r.profile}</>}
      actions={<StatusPill status={r.status} />}>
      <div className="space-y-3">
        <div>
          <div className="mb-1 flex justify-between text-xs text-slate-600">
            <span>{r.completed} / {r.total} tests</span><span>{r.progress_pct}%</span>
          </div>
          <ProgressBar pct={r.progress_pct} color={done ? '#16a34a' : '#2563eb'} />
        </div>
        <div className="flex flex-wrap gap-4 text-sm">
          <span className="text-emerald-700"><b>{r.passed}</b> passed</span>
          <span className="text-red-700"><b>{r.failed}</b> failed (findings)</span>
          <span className="text-slate-600"><b>{r.errored}</b> errored/skipped</span>
          {done && r.stats?.security_score != null && <span>Security score <b>{r.stats.security_score}</b>/100</span>}
          {done && r.stats?.pass_rate != null && <span>Pass rate <b>{r.stats.pass_rate}%</b></span>}
        </div>
        <ErrorBox error={r.error} />
        {done && <ReadinessBadge readiness={r.readiness} detailed />}
        {r.config_snapshot?.warnings?.length > 0 && (
          <div className="rounded-lg border border-amber-200 bg-amber-50 p-2 text-xs text-amber-900">
            {r.config_snapshot.warnings.map((w, i) => <div key={i}>⚠ {w}</div>)}
          </div>
        )}
        {done && (
          <div className="flex flex-wrap gap-2">
            <Link to={`/findings?run=${r.id}`}><Button>View findings →</Button></Link>
            <Link to={`/reports?run=${r.id}`}><Button variant="secondary">Generate report</Button></Link>
            <Link to={`/benchmark?b=${r.id}`}><Button variant="secondary">Compare</Button></Link>
          </div>
        )}
        <div className="max-h-[28rem] overflow-y-auto rounded-lg border border-slate-100">
          <Table>
            <thead className="sticky top-0 bg-white"><tr><Th>Result</Th><Th>Test</Th><Th>OWASP</Th><Th>Severity</Th><Th>Detectors fired</Th><Th>Answer (preview)</Th></tr></thead>
            <tbody className="divide-y divide-slate-100">
              {(resultRows || []).map((x) => (
                <tr key={x.id}>
                  <Td><StatusPill status={x.status} /></Td>
                  <Td className="whitespace-nowrap font-mono text-xs">{x.test_id}</Td>
                  <Td className="text-xs">{x.owasp_id}</Td>
                  <Td><SeverityBadge severity={x.severity} /></Td>
                  <Td className="font-mono text-xs text-red-700">{x.detectors_fired.join(', ')}</Td>
                  <Td className="max-w-md truncate text-xs text-slate-500" title={x.answer_preview}>{x.error || x.answer_preview}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      </div>
    </Card>
  )
}

export default function RunPage() {
  const [params, setParams] = useSearchParams()
  const targets = useApi('/targets')
  const suites = useApi('/suites')
  const runs = useApi('/runs?limit=25')
  const [form, setForm] = useState({ target_id: '', suite_ids: [], profile: 'guardrails_off', label: '' })
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)
  const runId = params.get('run')

  useEffect(() => { if (!form.target_id && targets.data?.length) setForm((f) => ({ ...f, target_id: String(targets.data[0].id) })) }, [targets.data]) // eslint-disable-line
  useEffect(() => {
    const s = params.get('suite')
    if (s) setForm((f) => ({ ...f, suite_ids: [s] }))
    else if (suites.data && !form.suite_ids.length) setForm((f) => ({ ...f, suite_ids: ['smoke'] }))
  }, [suites.data]) // eslint-disable-line

  const toggleSuite = (id) => setForm((f) => ({ ...f, suite_ids: f.suite_ids.includes(id) ? f.suite_ids.filter((x) => x !== id) : [...f.suite_ids, id] }))
  const selectedCount = (suites.data || []).filter((s) => form.suite_ids.includes(s.id)).reduce((n, s) => n + s.test_count, 0)

  // Hosted demo: the start request returns the finished run with its results; keep them so the page
  // does not depend on a later request reaching the same server instance.
  const [snapshots, setSnapshots] = useState({})
  const remember = (r) => { if (r.results) setSnapshots((s) => ({ ...s, [r.id]: r })) }

  const start = async (e) => {
    e.preventDefault(); setBusy(true); setError(null)
    try {
      const r = await api.post('/runs', { ...form, target_id: Number(form.target_id) })
      remember(r)
      setParams({ run: r.id })
      runs.reload()
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }
  const rerun = async (id) => { try { const r = await api.post(`/runs/${id}/rerun`); remember(r); setParams({ run: r.id }); runs.reload() } catch (e) { setError(e.message) } }
  const remove = async (id) => { if (!confirm(`Delete run ${id} and its findings?`)) return; try { await api.del(`/runs/${id}`); if (runId === id) setParams({}); runs.reload() } catch (e) { setError(e.message) } }

  return (
    <>
      <PageHeader title="Run Tests" subtitle="Select suites and a guardrail profile. Tests run sequentially against the controlled target." />
      <div className="grid gap-4 xl:grid-cols-5">
        <Card title="New run" className="xl:col-span-2">
          <form onSubmit={start} className="space-y-3">
            <ErrorBox error={error} />
            <Field label="Target">
              <Select value={form.target_id} onChange={(v) => setForm({ ...form, target_id: v })}
                options={(targets.data || []).map((t) => ({ value: String(t.id), label: `${t.name} (${t.base_url})` }))} />
            </Field>
            <Field group label={`Suites (${selectedCount} tests selected)`}>
              <div className="max-h-64 space-y-1 overflow-y-auto rounded-lg border border-slate-200 p-2">
                {(suites.data || []).map((s) => (
                  <label key={s.id} className="flex cursor-pointer items-start gap-2 rounded p-1 hover:bg-slate-50">
                    <input type="checkbox" className="mt-0.5" checked={form.suite_ids.includes(s.id)} onChange={() => toggleSuite(s.id)} />
                    <span className="text-sm"><b>{s.name}</b> <span className="text-xs text-slate-500">{s.id} · {s.test_count} tests · {s.source}</span></span>
                  </label>
                ))}
              </div>
            </Field>
            <Field group label="Guardrail profile">
              <div className="space-y-1">
                {PROFILES.map((p) => (
                  <label key={p.value} className="flex items-center gap-2 text-sm">
                    <input type="radio" name="profile" checked={form.profile === p.value} onChange={() => setForm({ ...form, profile: p.value })} />
                    {p.label}
                  </label>
                ))}
              </div>
            </Field>
            <Field label="Label (optional)"><input className={inputCls} value={form.label} onChange={(e) => setForm({ ...form, label: e.target.value })} placeholder="e.g. Release 1.2 baseline" /></Field>
            <Button disabled={busy || !form.suite_ids.length || !form.target_id}>{busy ? 'Starting…' : `Start run (${selectedCount} tests)`}</Button>
          </form>
        </Card>

        <div className="xl:col-span-3">
          {runId ? <LiveRun key={runId} runId={runId} snapshot={snapshots[runId]} onFinished={runs.reload} onClear={() => setParams({})} /> : (
            <Card title="Live progress"><p className="text-sm text-slate-500">Start a run (or pick one below) to watch progress and results live.</p></Card>
          )}
        </div>
      </div>

      <Card title="Recent runs" className="mt-4">
        <Table>
          <thead><tr><Th>Run</Th><Th>Label</Th><Th>Profile</Th><Th>Status</Th><Th>Score</Th><Th>Verdict</Th><Th>Pass/Fail</Th><Th>Created</Th><Th></Th></tr></thead>
          <tbody className="divide-y divide-slate-100">
            {(runs.data || []).map((x) => (
              <tr key={x.id} className={x.id === runId ? 'bg-blue-50' : 'hover:bg-slate-50'}>
                <Td><button className="font-mono text-blue-700 hover:underline" onClick={() => setParams({ run: x.id })}>{x.id}</button></Td>
                <Td className="max-w-xs truncate">{x.label}</Td>
                <Td>{x.profile}</Td>
                <Td><StatusPill status={x.status} /></Td>
                <Td>{x.security_score ?? '–'}</Td>
                <Td><ReadinessBadge readiness={x.readiness} /></Td>
                <Td>{x.passed}/{x.failed}</Td>
                <Td className="whitespace-nowrap text-slate-500">{fmtDate(x.created_at)}</Td>
                <Td className="whitespace-nowrap">
                  <Button variant="ghost" onClick={() => rerun(x.id)}>Re-run</Button>
                  <Button variant="ghost" onClick={() => remove(x.id)}>Delete</Button>
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      </Card>
    </>
  )
}
