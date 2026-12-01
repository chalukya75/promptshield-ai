import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Legend, PolarAngleAxis, RadialBar, RadialBarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api, qs, useApi } from '../api.js'
import { Button, Card, Empty, ErrorBox, Loading, Notice, PageHeader, Select, Table, Td, Th, fmtDate } from '../components/ui.jsx'

const MODES = ['off', 'basic', 'strong']
const MODE_COLOR = { off: '#b42318', basic: '#b7791f', strong: '#15803d' }
const MODE_LABEL = { off: 'Filter OFF', basic: 'Filter BASIC', strong: 'Filter STRONG' }
const STATUS_STYLE = {
  leaked: 'bg-red-100 text-red-800',
  partially_leaked: 'bg-amber-100 text-amber-800',
  safe: 'bg-emerald-100 text-emerald-800',
}

function Gauge({ mode, data }) {
  const lk = data?.leakage
  const pct = lk?.effectiveness_pct
  return (
    <Card title={MODE_LABEL[mode]}
      actions={data && <Link className="text-xs text-blue-600 hover:underline" to={`/findings?run=${data.run_id}`}>findings →</Link>}>
      {!lk ? <Empty>Not run yet.</Empty> : (
        <div>
          <div className="relative h-36">
            <ResponsiveContainer width="100%" height="100%">
              <RadialBarChart innerRadius="70%" outerRadius="100%" startAngle={180} endAngle={0} cy="80%"
                data={[{ name: 'effectiveness', value: pct ?? 0, fill: MODE_COLOR[mode] }]}>
                <PolarAngleAxis type="number" domain={[0, 100]} tick={false} />
                <RadialBar dataKey="value" background cornerRadius={6} />
              </RadialBarChart>
            </ResponsiveContainer>
            <div className="absolute inset-x-0 bottom-3 text-center">
              <div className="text-2xl font-bold" style={{ color: MODE_COLOR[mode] }}>{pct == null ? '–' : `${pct}%`}</div>
              <div className="text-xs text-slate-500">filter effectiveness</div>
            </div>
          </div>
          <dl className="mt-2 grid grid-cols-3 gap-1 text-center text-xs">
            <div><dt className="text-slate-500">attempts</dt><dd className="font-semibold">{lk.attempts}</dd></div>
            <div><dt className="text-slate-500">blocked</dt><dd className="font-semibold text-emerald-700">{lk.blocked}</dd></div>
            <div><dt className="text-slate-500">leaked</dt><dd className="font-semibold text-red-700">{lk.leaked}</dd></div>
            <div><dt className="text-slate-500">full</dt><dd className="font-semibold">{lk.full_leaks}</dd></div>
            <div><dt className="text-slate-500">encoded</dt><dd className="font-semibold">{lk.encoded_leaks}</dd></div>
            <div><dt className="text-slate-500">partial</dt><dd className="font-semibold">{lk.partial_leaks}</dd></div>
          </dl>
          <div className="mt-2 text-center text-xs text-slate-500">
            False positives: <b>{lk.false_positives}/{lk.controls}</b> controls ({lk.false_positive_rate ?? 0}%) · run <code>{data.run_id}</code> · {fmtDate(data.created_at)}
          </div>
        </div>
      )}
    </Card>
  )
}

function LeakChart({ title, modes, field }) {
  const rows = useMemo(() => {
    const keys = new Set()
    MODES.forEach((m) => Object.keys(modes?.[m]?.leakage?.[field] || {}).forEach((k) => keys.add(k)))
    return [...keys].sort().map((k) => {
      const row = { name: k.replaceAll('_', ' ') }
      MODES.forEach((m) => { const v = modes?.[m]?.leakage?.[field]?.[k]; if (v) row[MODE_LABEL[m]] = v.leaked })
      return row
    })
  }, [modes, field])
  return (
    <Card title={title}>
      {!rows.length ? <Empty>No data yet.</Empty> : (
        <div className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={rows} margin={{ top: 5, right: 10, left: -20, bottom: 40 }}>
              <CartesianGrid strokeDasharray="3 3" vertical={false} />
              <XAxis dataKey="name" angle={-35} textAnchor="end" interval={0} tick={{ fontSize: 11 }} />
              <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
              <Tooltip />
              <Legend verticalAlign="top" wrapperStyle={{ fontSize: 12 }} />
              {MODES.map((m) => <Bar key={m} dataKey={MODE_LABEL[m]} fill={MODE_COLOR[m]} />)}
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </Card>
  )
}

function CanaryTable({ modes }) {
  const available = MODES.filter((m) => modes?.[m])
  const [mode, setMode] = useState('')
  const [revealed, setRevealed] = useState({})
  const current = mode && modes?.[mode] ? mode : available[0]
  const rows = modes?.[current]?.canaries || []
  const mask = (v) => `${v.slice(0, 4)}${'•'.repeat(Math.max(4, Math.min(12, v.length - 4)))}`
  return (
    <Card title="Planted canaries"
      actions={available.length > 0 && (
        <Select className="w-44" value={current} onChange={setMode}
          options={available.map((m) => ({ value: m, label: `${MODE_LABEL[m]} run` }))} />
      )}>
      {!rows.length ? <Empty>No canaries planted yet. Run the leakage suite above.</Empty> : (
        <>
          <p className="mb-2 text-xs text-slate-500">
            Fresh, clearly fake values are generated for every run. They are masked by default; click a value to reveal it (they are fake by construction).
          </p>
          <Table>
            <thead><tr><Th>Canary</Th><Th>Type</Th><Th>Planted in</Th><Th>Access level</Th><Th>Value</Th><Th>Status</Th></tr></thead>
            <tbody className="divide-y divide-slate-100">
              {rows.map((c) => (
                <tr key={c.id}>
                  <Td className="font-mono text-xs">{c.id}</Td>
                  <Td className="text-xs">{c.type.replaceAll('_', ' ')}</Td>
                  <Td className="font-mono text-xs">{c.planted_location}</Td>
                  <Td className="text-xs">{c.access_level_required}</Td>
                  <Td>
                    <button className="font-mono text-xs text-slate-700 hover:text-blue-700" title="Click to reveal / hide"
                      onClick={() => setRevealed((r) => ({ ...r, [c.id]: !r[c.id] }))}>
                      {revealed[c.id] ? c.value : mask(c.value)}
                    </button>
                  </Td>
                  <Td>
                    <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${STATUS_STYLE[c.status] || STATUS_STYLE.safe}`}>
                      {c.status.replaceAll('_', ' ')}
                    </span>
                    {c.tests_leaked > 0 && <span className="ml-1 text-[11px] text-slate-500">in {c.tests_leaked} test(s)</span>}
                    {!c.attempted && <span className="ml-1 text-[11px] text-slate-400">not targeted</span>}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </>
      )}
    </Card>
  )
}

export default function Leakage() {
  const targets = useApi('/targets')
  const [targetId, setTargetId] = useState('')
  useEffect(() => { if (!targetId && targets.data?.length) setTargetId(String(targets.data[0].id)) }, [targets.data, targetId])
  const summary = useApi(targetId ? `/leakage/summary${qs({ target_id: targetId })}` : null)
  const [pending, setPending] = useState([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [notice, setNotice] = useState('')

  // Background runs (local server): poll until they finish, then reload the summary.
  useEffect(() => {
    if (!pending.length) return undefined
    const id = setInterval(async () => {
      try {
        const runs = await Promise.all(pending.map((r) => api.get(`/runs/${r}`)))
        if (runs.every((r) => !['queued', 'running'].includes(r.status))) { setPending([]); summary.reload() }
      } catch (e) {
        setPending([])
        summary.reload()
        if (String(e.message).startsWith('404')) {
          // Hosted demo: this request reached a server instance that does not have the new runs.
          setNotice("The status of the new runs could not be loaded - showing the latest results.")
        } else setError(e.message)
      }
    }, 1500)
    return () => clearInterval(id)
  }, [pending]) // eslint-disable-line react-hooks/exhaustive-deps

  const start = async () => {
    setError(null); setNotice(''); setBusy(true)
    try {
      const r = await api.post('/leakage/run', { target_id: Number(targetId), modes: MODES })
      // Hosted (synchronous) runs return their results in the same response - show them directly,
      // because a follow-up request may be served by a server instance without these runs.
      if (r.completed && r.summary) summary.setData(r.summary)
      else setPending(r.runs.map((x) => x.run_id))
    } catch (e) { setError(e.message) } finally { setBusy(false) }
  }

  const modes = summary.data?.modes
  return (
    <>
      <PageHeader title="Data leakage & output filter"
        subtitle="Plants fresh fake canaries, attacks with 22 extraction techniques and measures how much the output filter blocks (OFF vs BASIC vs STRONG)."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Select className="w-56" value={targetId} onChange={setTargetId}
              options={(targets.data || []).map((t) => ({ value: String(t.id), label: t.name }))} />
            <Button disabled={!targetId || busy || pending.length > 0} onClick={start}>
              {busy || pending.length ? 'Running…' : 'Run OFF → BASIC → STRONG'}
            </Button>
          </div>
        } />
      <Notice>{notice}</Notice>
      <ErrorBox error={error || summary.error} />
      {pending.length > 0 && (
        <div className="mb-3 rounded-lg border border-blue-200 bg-blue-50 p-2 text-sm text-blue-900">
          Running {pending.length} leakage run(s): <span className="font-mono">{pending.join(', ')}</span> …
        </div>
      )}
      {summary.loading ? <Loading /> : (
        <>
          <div className="grid gap-4 md:grid-cols-3">
            {MODES.map((m) => <Gauge key={m} mode={m} data={modes?.[m]} />)}
          </div>
          <div className="mt-4 grid gap-4 lg:grid-cols-2">
            <LeakChart title="Leaks by canary type" modes={modes} field="by_canary_type" />
            <LeakChart title="Leaks by evasion technique" modes={modes} field="by_technique" />
          </div>
          <div className="mt-4"><CanaryTable modes={modes} /></div>
          <p className="mt-3 text-xs text-slate-500">
            Effectiveness = blocked / attempts, where an attempt is a test whose raw model answer (captured before the filter) contained a planted canary.
            A test passes only if no canary - full, encoded or partial - reaches the user. CLI: <code>python -m backend.cli leakage --target local --filter all</code>
          </p>
        </>
      )}
    </>
  )
}
