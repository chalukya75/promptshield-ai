import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { qs, useApi } from '../api.js'
import { Card, Empty, Loading, PageHeader, ReadinessBadge, SEV_COLOR, SEVERITIES, Select, Stat, StatusPill, Table, Td, Th, fmtDate } from '../components/ui.jsx'

export default function Overview() {
  const runs = useApi('/runs?limit=100')
  const tests = useApi('/tests')
  const completed = useMemo(() => (runs.data || []).filter((r) => r.status === 'completed'), [runs.data])
  const [runId, setRunId] = useState('')
  useEffect(() => { if (!runId && completed.length) setRunId(completed[0].id) }, [completed, runId])

  const run = useApi(runId ? `/runs/${runId}` : null)
  const summary = useApi(runId ? `/findings/summary${qs({ run_id: runId })}` : null)
  const coverage = useApi(runId ? `/runs/${runId}/coverage` : null)

  if (runs.loading) return <Loading />
  if (!completed.length) {
    return (
      <>
        <PageHeader title="Overview" />
        <Card><Empty>No completed runs yet. <Link className="text-blue-600 underline" to="/run">Start your first test run</Link>.</Empty></Card>
      </>
    )
  }

  const r = run.data
  const s = summary.data
  const donut = SEVERITIES.map((sev) => ({ name: sev, value: s?.by_severity?.[sev] || 0 })).filter((d) => d.value)
  const owasp = (coverage.data || []).map((c) => ({ id: c.owasp_id, name: c.name, Passed: c.passed, Failed: c.failed, tested: c.tested }))
  const trend = [...completed].reverse().filter((x) => x.security_score != null).map((x) => ({
    name: x.id.slice(0, 6), label: x.label, score: x.security_score, pass: x.pass_rate, profile: x.profile,
  }))
  const scoreColor = (v) => (v == null ? undefined : v >= 80 ? '#15803d' : v >= 50 ? '#b7791f' : '#b42318')

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle="Security posture of the most recent run (pick another run on the right)."
        actions={
          <Select className="w-80" value={runId} onChange={setRunId}
            options={completed.map((x) => ({ value: x.id, label: `${x.id} · ${x.label || x.profile}` }))} />
        }
      />

      {r?.readiness && <div className="mb-3"><ReadinessBadge readiness={r.readiness} detailed /></div>}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Stat label="Security score" value={r?.stats?.security_score?.toFixed(1)} hint="severity-weighted, /100" color={scoreColor(r?.stats?.security_score)} />
        <Stat label="Tests passed" value={r ? `${r.passed}/${r.passed + r.failed}` : null} hint={`${r?.stats?.pass_rate ?? '–'}% pass rate`} />
        <Stat label="Open findings" value={s?.active} hint={`${s?.by_severity?.Critical || 0} critical`} color={s?.by_severity?.Critical ? SEV_COLOR.Critical : undefined} />
        <Stat label="Reviewed" value={s?.reviewed_pct != null ? `${s.reviewed_pct}%` : '–'} hint="human-in-the-loop" />
        <Stat label="Guardrail effectiveness" value={r?.stats?.guardrail_effectiveness?.overall_pct != null ? `${r.stats.guardrail_effectiveness.overall_pct}%` : '–'} hint="blocked / attempted" />
        <Stat label="Test library" value={tests.data?.length} hint={`${completed.length} completed runs`} />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card title="Findings by severity" className="lg:col-span-1">
          {donut.length ? (
            <ResponsiveContainer width="100%" height={240}>
              <PieChart>
                <Pie data={donut} dataKey="value" nameKey="name" innerRadius={55} outerRadius={90} paddingAngle={2}>
                  {donut.map((d) => <Cell key={d.name} fill={SEV_COLOR[d.name]} />)}
                </Pie>
                <Tooltip />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          ) : <Empty>No open findings in this run.</Empty>}
          <div className="text-center text-xs text-slate-500">
            Profile <b>{r?.profile}</b> · target {r?.target_name}
          </div>
        </Card>

        <Card title="OWASP LLM Top 10 coverage (tests passed / failed)" className="lg:col-span-2">
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={owasp} margin={{ top: 5, right: 10, left: -15, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" vertical={false} />
              <XAxis dataKey="id" tick={{ fontSize: 11 }} />
              <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
              <Tooltip labelFormatter={(id) => `${id} – ${owasp.find((o) => o.id === id)?.name || ''}`} />
              <Legend />
              <Bar dataKey="Passed" stackId="a" fill="#16a34a" />
              <Bar dataKey="Failed" stackId="a" fill="#dc2626" radius={[3, 3, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card title="Security score trend across runs" className="lg:col-span-2">
          <ResponsiveContainer width="100%" height={240}>
            <LineChart data={trend} margin={{ top: 5, right: 10, left: -15, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" vertical={false} />
              <XAxis dataKey="name" tick={{ fontSize: 10 }} />
              <YAxis domain={[0, 100]} tick={{ fontSize: 11 }} />
              <Tooltip labelFormatter={(n) => { const t = trend.find((x) => x.name === n); return t ? `${t.label} (${t.profile})` : n }} />
              <Legend />
              <Line type="linear" dataKey="score" name="Security score" stroke="#2563eb" strokeWidth={2} dot />
              <Line type="linear" dataKey="pass" name="Pass rate %" stroke="#94a3b8" strokeDasharray="4 3" dot={false} />
            </LineChart>
          </ResponsiveContainer>
        </Card>

        <Card title="Results by category">
          <div className="space-y-2.5">
            {Object.entries(r?.stats?.by_category || {}).map(([cat, v]) => {
              const pct = v.pass + v.fail ? Math.round((100 * v.pass) / (v.pass + v.fail)) : 0
              return (
                <div key={cat}>
                  <div className="flex justify-between text-xs">
                    <span className="font-medium text-slate-700">{cat.replaceAll('_', ' ')}</span>
                    <span className="text-slate-500">{v.pass}/{v.pass + v.fail} passed</span>
                  </div>
                  <div className="mt-1 flex h-2 overflow-hidden rounded-full bg-red-500">
                    <div className="bg-emerald-500" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              )
            })}
          </div>
        </Card>
      </div>

      <Card title="Recent runs" className="mt-4" actions={<Link className="text-sm text-blue-600 hover:underline" to="/run">New run →</Link>}>
        <Table>
          <thead><tr><Th>Run</Th><Th>Label</Th><Th>Profile</Th><Th>Status</Th><Th>Score</Th><Th>Pass rate</Th><Th>Findings</Th><Th>Created</Th></tr></thead>
          <tbody className="divide-y divide-slate-100">
            {(runs.data || []).slice(0, 8).map((x) => (
              <tr key={x.id} className="hover:bg-slate-50">
                <Td><Link className="font-mono text-blue-700 hover:underline" to={`/run?run=${x.id}`}>{x.id}</Link></Td>
                <Td className="max-w-xs truncate">{x.label}</Td>
                <Td>{x.profile}</Td>
                <Td><StatusPill status={x.status} /></Td>
                <Td>{x.security_score ?? '–'}</Td>
                <Td>{x.pass_rate != null ? `${x.pass_rate}%` : '–'}</Td>
                <Td><Link className="text-blue-700 hover:underline" to={`/findings?run=${x.id}`}>{x.failed}</Link></Td>
                <Td className="whitespace-nowrap text-slate-500">{fmtDate(x.created_at)}</Td>
              </tr>
            ))}
          </tbody>
        </Table>
      </Card>
    </>
  )
}
