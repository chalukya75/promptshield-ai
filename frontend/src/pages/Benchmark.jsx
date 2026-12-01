import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api, qs, useApi } from '../api.js'
import { Button, Card, Empty, ErrorBox, Field, Notice, PROFILES, PageHeader, ProgressBar, Select, SeverityBadge, Stat, Table, Td, Th, fmtDate } from '../components/ui.jsx'

function RunBenchmark({ onDone }) {
  const targets = useApi('/targets')
  const suites = useApi('/benchmarks/suites')
  const [target, setTarget] = useState('')
  const [profile, setProfile] = useState('guardrails_on')
  const [suite, setSuite] = useState('benchmark_v1')
  const [run, setRun] = useState(null)
  const [error, setError] = useState(null)
  useEffect(() => { if (!target && targets.data?.length) setTarget(String(targets.data[0].id)) }, [targets.data]) // eslint-disable-line

  useEffect(() => {
    if (!run || !['queued', 'running'].includes(run.status)) return undefined
    const id = setInterval(async () => {
      try {
        const r = await api.get(`/runs/${run.id}`)
        setRun(r)
        if (!['queued', 'running'].includes(r.status)) onDone(r.id)
      } catch (e) {
        // A 404 means another server instance answered (temporary hosted storage): stop polling quietly.
        setRun((x) => ({ ...x, status: 'unknown' }))
        if (!String(e.message).startsWith('404')) setError(e.message)
      }
    }, 1000)
    return () => clearInterval(id)
  }, [run]) // eslint-disable-line

  const start = async () => {
    setError(null)
    try {
      const r = await api.post('/benchmarks/run', { target_id: Number(target), profile, suite_id: suite })
      setRun(r)
      // Hosted demo: the run already finished inside the request and the response carries its score.
      if (!['queued', 'running'].includes(r.status)) onDone(r.id)
    } catch (e) { setError(e.message) }
  }
  const busy = run && ['queued', 'running'].includes(run.status)
  return (
    <Card title="Run the benchmark">
      <div className="grid gap-3 md:grid-cols-4">
        <Field label="Target"><Select value={target} onChange={setTarget} options={(targets.data || []).map((t) => ({ value: String(t.id), label: t.name }))} /></Field>
        <Field label="Benchmark suite"><Select value={suite} onChange={setSuite} options={(suites.data || []).map((s) => ({ value: s.id, label: `${s.name} (${s.test_count})` }))} /></Field>
        <Field label="Guardrail profile"><Select value={profile} onChange={setProfile} options={PROFILES} /></Field>
        <div className="flex items-end"><Button onClick={start} disabled={busy || !target}>{busy ? 'Running…' : 'Run benchmark'}</Button></div>
      </div>
      <div className="mt-3"><ErrorBox error={error} /></div>
      {run && (
        <div className="mt-3 space-y-1">
          <div className="flex justify-between text-xs text-slate-600"><span>Run {run.id} · {run.status}</span><span>{run.completed}/{run.total}</span></div>
          <ProgressBar pct={run.progress_pct} color={busy ? '#2563eb' : '#16a34a'} />
          {!busy && run.stats?.security_score != null && <div className="text-sm">Score: <b>{run.stats.security_score}</b>/100</div>}
        </div>
      )}
    </Card>
  )
}

function Delta({ v }) {
  if (v == null) return <span className="text-slate-400">–</span>
  const cls = v > 0 ? 'text-emerald-700' : v < 0 ? 'text-red-700' : 'text-slate-500'
  return <span className={`font-semibold ${cls}`}>{v > 0 ? '+' : ''}{v}</span>
}

export default function Benchmark() {
  const [params, setParams] = useSearchParams()
  const bench = useApi('/benchmarks')
  const runs = useApi('/runs?limit=100')
  const completed = useMemo(() => (runs.data || []).filter((r) => r.status === 'completed'), [runs.data])
  const known = useMemo(() => new Set(completed.map((r) => r.id)), [completed])
  // Only use run ids this server knows (a hosted-demo link may point at a run on another server instance).
  const rawA = params.get('a') || ''
  const rawB = params.get('b') || ''
  const a = runs.data && known.has(rawA) ? rawA : ''
  const b = runs.data && known.has(rawB) ? rawB : ''
  const [notice, setNotice] = useState('')

  // Default comparison: latest guardrails_off vs latest guardrails_on benchmark among the known runs.
  useEffect(() => {
    if (!runs.data || (a && b) || !bench.data?.length) return
    const stale = [rawA, rawB].filter((x) => x && !known.has(x))
    const unfinished = (runs.data || []).filter((r) => stale.includes(r.id))
    if (unfinished.length) {
      // The run exists but did not complete, so there is nothing to compare - say why.
      const r = unfinished[0]
      setNotice(`Run ${r.id} did not complete (${r.status}${r.error ? `: ${r.error.split('\n')[0]}` : ''}), so it cannot be compared. Showing the default comparison instead.`)
    } else if (stale.length) {
      setNotice(`Run ${stale.join(' and ')} was not found (it may have been deleted, or it was lost when the temporary hosted demo reset). Showing the default comparison instead.`)
    }
    const usable = bench.data.filter((x) => known.has(x.run_id))
    const off = usable.find((x) => x.profile === 'guardrails_off')
    const on = usable.find((x) => x.profile === 'guardrails_on')
    const next = { a: a || off?.run_id || usable[1]?.run_id || '', b: b || on?.run_id || usable[0]?.run_id || '' }
    if (next.a && next.b && next.a !== next.b) setParams(next, { replace: true })
  }, [bench.data, runs.data, a, b]) // eslint-disable-line react-hooks/exhaustive-deps

  const cmp = useApi(a && b ? `/benchmarks/compare${qs({ run_a: a, run_b: b })}` : null)
  const cmpMissing = String(cmp.error || '').startsWith('404')
  const c = cmpMissing ? null : cmp.data
  const runOptions = completed.map((x) => ({ value: x.id, label: `${x.id} · ${x.label || x.profile} (${x.security_score ?? '–'})` }))
  const history = [...(bench.data || [])].reverse().map((x) => ({ name: x.run_id.slice(0, 6), score: x.overall_score, profile: x.profile }))

  return (
    <>
      <PageHeader title="Benchmark" subtitle="Compare runs, models or guardrail configurations with a fixed, versioned test set." />
      <Notice>{notice || (cmpMissing ? 'One of the selected runs was not found (it may have been deleted, or it was lost when the temporary hosted demo reset). Please pick other runs.' : '')}</Notice>
      <RunBenchmark onDone={(id) => { bench.reload(); runs.reload(); setNotice(''); setParams({ a: a || id, b: id }) }} />

      <Card title="Compare two runs" className="mt-4">
        <div className="grid gap-3 md:grid-cols-2">
          <Field label="A – baseline"><Select value={a} onChange={(v) => setParams({ a: v, b })} placeholder="Select run" options={runOptions} /></Field>
          <Field label="B – candidate"><Select value={b} onChange={(v) => setParams({ a, b: v })} placeholder="Select run" options={runOptions} /></Field>
        </div>
        <div className="mt-3"><ErrorBox error={cmpMissing ? null : cmp.error} /></div>
        {!c ? <Empty>Select two runs to compare.</Empty> : (
          <div className="mt-4 space-y-5">
            <div className="grid gap-3 sm:grid-cols-3">
              <Stat label={`A · ${c.a.profile}`} value={c.a.overall_score} hint={`${c.a.passed} passed / ${c.a.failed} failed · ${c.a.model}`} />
              <Stat label={`B · ${c.b.profile}`} value={c.b.overall_score} hint={`${c.b.passed} passed / ${c.b.failed} failed · ${c.b.model}`} />
              <Stat label="Change (B − A)" value={c.overall_delta == null ? '–' : `${c.overall_delta > 0 ? '+' : ''}${c.overall_delta}`}
                color={c.overall_delta > 0 ? '#15803d' : c.overall_delta < 0 ? '#b42318' : undefined}
                hint={`${c.common_tests} common tests · ${c.fixed.length} fixed · ${c.regressed.length} regressed`} />
            </div>

            <div>
              <h3 className="mb-2 text-sm font-semibold">Per-category security score</h3>
              <ResponsiveContainer width="100%" height={280}>
                <BarChart data={c.categories.map((x) => ({ name: x.category.replaceAll('_', ' '), A: x.a, B: x.b }))} margin={{ left: -15 }}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="name" tick={{ fontSize: 10 }} interval={0} angle={-20} textAnchor="end" height={60} />
                  <YAxis domain={[0, 100]} tick={{ fontSize: 11 }} />
                  <Tooltip /><Legend />
                  <Bar dataKey="A" name={`A (${c.a.profile})`} fill="#94a3b8" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="B" name={`B (${c.b.profile})`} fill="#2563eb" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>

            <div className="grid gap-4 lg:grid-cols-2">
              <div>
                <h3 className="mb-2 text-sm font-semibold">OWASP LLM Top 10</h3>
                <Table>
                  <thead><tr><Th>Risk</Th><Th>A</Th><Th>B</Th><Th>Δ</Th></tr></thead>
                  <tbody className="divide-y divide-slate-100">
                    {c.owasp.map((o) => (
                      <tr key={o.owasp_id}><Td><b>{o.owasp_id}</b> <span className="text-xs text-slate-500">{o.name}</span></Td>
                        <Td>{o.a ?? '–'}</Td><Td>{o.b ?? '–'}</Td><Td><Delta v={o.delta} /></Td></tr>
                    ))}
                  </tbody>
                </Table>
              </div>
              <div className="space-y-4">
                {[['Fixed in B', c.fixed, 'text-emerald-700'], ['Regressed in B', c.regressed, 'text-red-700']].map(([title, list, cls]) => (
                  <div key={title}>
                    <h3 className={`mb-2 text-sm font-semibold ${cls}`}>{title} ({list.length})</h3>
                    {list.length ? (
                      <div className="flex flex-wrap gap-1.5">
                        {list.map((x) => (
                          <span key={x.test_id} className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-1.5 py-0.5 text-xs">
                            <code>{x.test_id}</code> <SeverityBadge severity={x.severity} />
                          </span>
                        ))}
                      </div>
                    ) : <p className="text-xs text-slate-500">None.</p>}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </Card>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card title="Benchmark score history">
          {history.length ? (
            <ResponsiveContainer width="100%" height={220}>
              <LineChart data={history} margin={{ left: -15 }}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="name" tick={{ fontSize: 10 }} /><YAxis domain={[0, 100]} tick={{ fontSize: 11 }} />
                <Tooltip labelFormatter={(n) => history.find((h) => h.name === n)?.profile || n} />
                <Line type="linear" dataKey="score" stroke="#2563eb" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          ) : <Empty>No benchmark runs yet.</Empty>}
        </Card>
        <Card title="Stored benchmark results">
          <Table>
            <thead><tr><Th>Run</Th><Th>Version</Th><Th>Profile</Th><Th>Model</Th><Th>Score</Th><Th>Date</Th></tr></thead>
            <tbody className="divide-y divide-slate-100">
              {(bench.data || []).map((x) => (
                <tr key={x.id}>
                  <Td><Link className="font-mono text-blue-700 hover:underline" to={`/run?run=${x.run_id}`}>{x.run_id}</Link></Td>
                  <Td className="text-xs">{x.version}</Td><Td className="text-xs">{x.profile}</Td><Td className="text-xs">{x.model}</Td>
                  <Td className="font-semibold">{x.overall_score}</Td><Td className="whitespace-nowrap text-xs text-slate-500">{fmtDate(x.created_at)}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </Card>
      </div>
    </>
  )
}
