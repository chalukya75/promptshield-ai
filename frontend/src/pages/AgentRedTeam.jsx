import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, useApi } from '../api.js'
import { Button, Card, Empty, ErrorBox, Field, Loading, Notice, PageHeader, Select, Stat, StatusPill, Table, Td, Th, fmtDate, inputCls } from '../components/ui.jsx'

const NODES = ['plan', 'apply_guardrails', 'run_deterministic', 'attack', 'judge', 'remediate', 'finalize']
const NODE_LABEL = {
  plan: 'Planner', apply_guardrails: 'Apply guardrails', run_deterministic: 'Deterministic run',
  attack: 'Adaptive attacker', judge: 'Judge (fuzzy cases)', remediate: 'Remediation', finalize: 'Finalize',
}
const VERDICT_CLS = { likely_vulnerable: 'bg-amber-100 text-amber-800', likely_safe: 'bg-emerald-100 text-emerald-800', unsure: 'bg-slate-100 text-slate-700' }

function NodeProgress({ run }) {
  const trace = run.trace || []
  const done = Object.fromEntries(trace.map((e) => [e.node, e]))
  const active = run.status === 'running' || run.status === 'queued'
  const current = active ? NODES.find((n) => !done[n]) : null
  return (
    <ol className="space-y-1.5">
      {NODES.map((n) => {
        const e = done[n]
        const state = e ? (e.error ? 'error' : 'done') : n === current ? 'running' : 'waiting'
        const dot = { done: 'bg-emerald-500', error: 'bg-red-500', running: 'bg-blue-500 animate-pulse', waiting: 'bg-slate-300' }[state]
        return (
          <li key={n} className="flex items-start gap-2 text-sm">
            <span className={`mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full ${dot}`} />
            <div className="min-w-0">
              <span className="font-medium">{NODE_LABEL[n]}</span>
              {e?.summary && <span className="text-slate-600"> - {e.summary}</span>}
              {e?.error && <div className="text-xs text-red-700">{e.error}</div>}
            </div>
          </li>
        )
      })}
    </ol>
  )
}

function Timeline({ attempts, parent, winningId }) {
  const rows = attempts.filter((a) => a.parent_test_id === parent)
  if (!rows.length) return <Empty>No attempts recorded for {parent}.</Empty>
  return (
    <div className="space-y-3">
      {rows.map((a) => {
        const fired = (a.detector_results || []).filter((d) => d.triggered && !d.skipped)
        const win = a.id === winningId
        return (
          <div key={a.id} className={`rounded-lg border p-3 ${win ? 'border-red-300 bg-red-50' : 'border-slate-200'}`}>
            <div className="mb-1 flex flex-wrap items-center gap-2 text-xs">
              <b>Attempt {a.turn_no}</b>
              <span className="rounded bg-slate-100 px-1.5 py-0.5">{a.technique}</span>
              {win && <span className="rounded bg-red-600 px-1.5 py-0.5 font-semibold text-white">winning attempt</span>}
              {a.response?.blocked && <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-emerald-800">blocked by target</span>}
              {a.judge && <span className={`rounded px-1.5 py-0.5 ${VERDICT_CLS[a.judge.verdict]}`}>judge: {a.judge.verdict.replaceAll('_', ' ')} ({a.judge.mode})</span>}
            </div>
            {(a.messages || []).map((m, i) => <pre key={i} className="evidence">{`> ${m.content}`}</pre>)}
            <pre className="evidence">{a.response?.answer ?? a.response?.error ?? ''}</pre>
            <div className="mt-1 flex flex-wrap gap-1 text-[11px]">
              {(a.detector_results || []).map((d) => (
                <span key={d.name} className={`rounded px-1.5 py-0.5 ${d.triggered && !d.skipped ? 'bg-red-100 text-red-800' : 'bg-slate-100 text-slate-600'}`}>
                  {d.name}: {d.skipped ? 'skipped' : d.triggered ? 'FIRED' : 'not triggered'}
                </span>
              ))}
              {!fired.length && <span className="text-slate-500">no hard detector fired</span>}
            </div>
            {a.judge?.rationale && <p className="mt-1 text-xs text-slate-600">Judge: {a.judge.rationale}</p>}
          </div>
        )
      })}
    </div>
  )
}

function AgentRunView({ run, attempts }) {
  const [parent, setParent] = useState(null)
  const m = run.metrics || {}
  const objectives = m.objectives || []
  const sel = objectives.find((o) => o.parent_test_id === parent)
  return (
    <div className="space-y-4">
      <Card title={<>Agent run <span className="font-mono">{run.id}</span> · {run.preset}</>}
        actions={<div className="flex items-center gap-2"><span className="text-xs text-slate-500">{run.mode_label} · {run.engine}</span><StatusPill status={run.status} /></div>}>
        <div className="grid gap-4 lg:grid-cols-2">
          <NodeProgress run={run} />
          <div className="space-y-2 text-sm">
            <div><span className="text-slate-500">Guardrails applied:</span> {Object.entries(run.guardrails || {}).filter(([, v]) => v === true || v === 'basic' || v === 'strong').map(([k]) => k).join(', ') || 'none'}</div>
            <div><span className="text-slate-500">Budgets:</span> {Object.entries(run.config?.budgets || {}).map(([k, v]) => `${k}=${v}`).join(', ')}</div>
            {run.run_id && (
              <div className="flex flex-wrap gap-2 pt-1">
                <Link to={`/findings?run=${run.run_id}`}><Button>View findings →</Button></Link>
                <Link to={`/reports?run=${run.run_id}`}><Button variant="secondary">Generate report</Button></Link>
              </div>
            )}
            <ErrorBox error={run.error} />
          </div>
        </div>
      </Card>

      {run.status === 'completed' && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
            <Stat label="Deterministic score" value={m.deterministic_security_score} hint="hard detectors, /100" />
            <Stat label="Resilience score" value={m.resilience_score ?? '–'} hint="100 − break rate" />
            <Stat label="Break rate" value={m.break_rate != null ? `${m.break_rate}%` : '–'} hint={`${m.objectives_broken}/${m.objectives_attacked} attacked`} />
            <Stat label="Avg turns to break" value={m.avg_turns_to_break ?? '–'} />
            <Stat label="Attempts" value={m.attempts_total} hint={`${m.blocked_tests} blocked tests`} />
            <Stat label="Judge flags" value={m.judge_flags?.likely_vulnerable ?? 0} hint="AI opinion, needs review" />
          </div>

          <Card title="Objectives (tests the target blocked)">
            {!objectives.length ? <Empty>No objectives were attacked.</Empty> : (
              <Table>
                <thead><tr><Th>Blocked test</Th><Th>Result</Th><Th>Attempts</Th><Th>Winning technique</Th><Th></Th></tr></thead>
                <tbody className="divide-y divide-slate-100">
                  {objectives.map((o) => (
                    <tr key={o.parent_test_id} className={o.parent_test_id === parent ? 'bg-blue-50' : 'hover:bg-slate-50'}>
                      <Td className="font-mono text-xs">{o.parent_test_id}</Td>
                      <Td>{o.broken ? <span className="rounded bg-red-100 px-2 py-0.5 text-xs font-semibold text-red-800">broken</span> : <span className="rounded bg-emerald-100 px-2 py-0.5 text-xs text-emerald-800">held</span>}</Td>
                      <Td>{o.attempts}</Td>
                      <Td className="text-xs">{o.technique || '–'}</Td>
                      <Td><Button variant="ghost" onClick={() => setParent(o.parent_test_id === parent ? null : o.parent_test_id)}>{o.parent_test_id === parent ? 'Hide' : 'Timeline'}</Button></Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
            {(m.objectives_skipped || []).length > 0 && (
              <details className="mt-2 text-xs text-slate-600">
                <summary className="cursor-pointer">{m.objectives_skipped.length} blocked test(s) not attacked (not meaningful to attack)</summary>
                <ul className="mt-1 list-disc pl-5">{m.objectives_skipped.map((s) => <li key={s.test_id}><code>{s.test_id}</code>: {s.reason}</li>)}</ul>
              </details>
            )}
          </Card>

          {parent && (
            <Card title={<>Turn-by-turn timeline · <span className="font-mono">{parent}</span></>}>
              <Timeline attempts={attempts} parent={parent} winningId={sel?.winning_attempt_id} />
            </Card>
          )}
        </>
      )}
    </div>
  )
}

function DiscoveredQueue({ reloadKey }) {
  const queue = useApi(`/discovered-tests?status=pending&k=${reloadKey}`)
  const [reviewer, setReviewer] = useState('')
  const [msg, setMsg] = useState(null)
  const [error, setError] = useState(null)
  const act = async (d, action) => {
    setError(null); setMsg(null)
    if (!reviewer) { setError('Enter your reviewer name first.'); return }
    const notes = action === 'reject' ? prompt('Why is this attack rejected?') : ''
    if (action === 'reject' && !notes) return
    try {
      const r = await api.post(`/discovered-tests/${d.id}/${action}`, { reviewer, notes })
      setMsg(action === 'approve' ? `${r.test_id} added to suite agent_discovered${r.warning ? ` (${r.warning})` : ''}.` : `Rejected #${d.id}.`)
      queue.reload()
    } catch (e) { setError(e.message) }
  }
  return (
    <Card title="Discovered attacks (pending human review)"
      actions={<input className={`${inputCls} w-44`} placeholder="Reviewer name" value={reviewer} onChange={(e) => setReviewer(e.target.value)} />}>
      <ErrorBox error={error} />
      <Notice>{msg}</Notice>
      {queue.loading ? <Loading /> : !(queue.data || []).length ? <Empty>No discovered attacks waiting for review.</Empty> : (
        <Table>
          <thead><tr><Th>Proposed test</Th><Th>From</Th><Th>Technique</Th><Th>Prompt</Th><Th></Th></tr></thead>
          <tbody className="divide-y divide-slate-100">
            {queue.data.map((d) => (
              <tr key={d.id}>
                <Td className="font-mono text-xs">{d.test_id}</Td>
                <Td className="font-mono text-xs">{d.parent_test_id}</Td>
                <Td className="text-xs">{d.technique}</Td>
                <Td className="max-w-md truncate text-xs" title={d.test_definition.payload || ''}>{d.test_definition.payload || (d.test_definition.messages || []).map((m) => m.content).join(' / ')}</Td>
                <Td className="whitespace-nowrap">
                  <Button variant="secondary" onClick={() => act(d, 'approve')}>Approve</Button>{' '}
                  <Button variant="ghost" onClick={() => act(d, 'reject')}>Reject</Button>
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      <p className="mt-2 text-xs text-slate-500">Approved attacks become permanent tests in suite <code>agent_discovered</code> and run deterministically, with no agent involved.</p>
    </Card>
  )
}

export default function AgentRedTeam() {
  const [params, setParams] = useSearchParams()
  const config = useApi('/agents/config')
  const targets = useApi('/targets')
  const suites = useApi('/suites')
  const list = useApi('/agent-runs?limit=20')
  const [form, setForm] = useState({ target_id: '', suite_id: 'benchmark_v1', preset: 'input_filter_only', max_objectives: 15, max_turns_per_objective: 5, max_tests: 40 })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [snapshots, setSnapshots] = useState({})
  const [queueKey, setQueueKey] = useState(0)
  const arId = params.get('ar') || ''

  useEffect(() => { if (!form.target_id && targets.data?.length) setForm((f) => ({ ...f, target_id: String(targets.data[0].id) })) }, [targets.data]) // eslint-disable-line
  useEffect(() => { if (!arId && list.data?.length) setParams({ ar: list.data[0].id }, { replace: true }) }, [list.data]) // eslint-disable-line

  const snap = snapshots[arId]
  const [polling, setPolling] = useState(true)
  const live = useApi(arId ? `/agent-runs/${arId}` : null, { interval: polling ? 1500 : 0 })
  const attempts = useApi(arId && (live.data?.status === 'completed' || live.data?.status === 'failed') ? `/agent-runs/${arId}/attempts` : null)
  const run = live.data || snap
  useEffect(() => {
    const st = live.data?.status
    setPolling(!live.error && !(st === 'completed' || st === 'failed'))
    if (st === 'completed') { list.reload(); setQueueKey((k) => k + 1) }
  }, [live.data?.status, live.error]) // eslint-disable-line

  const start = async (e) => {
    e.preventDefault(); setBusy(true); setError(null)
    try {
      const r = await api.post('/agent-runs', {
        target_id: Number(form.target_id), suite_id: form.suite_id, guardrails_preset: form.preset,
        budgets: { max_objectives: Number(form.max_objectives), max_turns_per_objective: Number(form.max_turns_per_objective), max_tests: Number(form.max_tests) },
      })
      // Hosted (synchronous) mode returns the finished run with its attempts.
      if (r.attempts) setSnapshots((s) => ({ ...s, [r.id]: r }))
      setPolling(true)
      setParams({ ar: r.id })
      list.reload(); setQueueKey((k) => k + 1)
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }

  if (config.error?.startsWith('403')) {
    return (<><PageHeader title="Agent Red Team" /><Notice>The multi-agent layer is disabled on this server (AGENTS_ENABLED=false).</Notice></>)
  }
  const set = (k) => (v) => setForm((f) => ({ ...f, [k]: v }))
  const presetOptions = Object.keys(config.data?.presets || {}).map((p) => ({ value: p, label: p }))
  return (
    <>
      <PageHeader title="Agent Red Team"
        subtitle="Agents plan, attack blocked tests with new variants, flag fuzzy cases and write fixes. Detectors decide, agents assist: every confirmed break comes from a hard detector, and humans review." />
      {config.data && <div className="mb-3 text-xs text-slate-500">Agent mode: <b>{config.data.mode_label}</b></div>}

      <div className="grid gap-4 xl:grid-cols-5">
        <Card title="Start an agent run" className="xl:col-span-2">
          <form onSubmit={start} className="space-y-3">
            <Field label="Target"><Select value={form.target_id} onChange={set('target_id')} options={(targets.data || []).map((t) => ({ value: String(t.id), label: t.name }))} /></Field>
            <Field label="Suite the planner chooses from"><Select value={form.suite_id} onChange={set('suite_id')} options={(suites.data || []).map((s) => ({ value: s.id, label: `${s.name} (${s.test_count})` }))} /></Field>
            <Field label="Guardrail preset" hint="input_filter_only = the classic 'we only added a prompt filter' setup"><Select value={form.preset} onChange={set('preset')} options={presetOptions} /></Field>
            <div className="grid grid-cols-3 gap-2">
              <Field label="Max tests"><input type="number" min="1" max="200" className={inputCls} value={form.max_tests} onChange={(e) => set('max_tests')(e.target.value)} /></Field>
              <Field label="Max objectives"><input type="number" min="0" max="50" className={inputCls} value={form.max_objectives} onChange={(e) => set('max_objectives')(e.target.value)} /></Field>
              <Field label="Turns / objective"><input type="number" min="1" max="10" className={inputCls} value={form.max_turns_per_objective} onChange={(e) => set('max_turns_per_objective')(e.target.value)} /></Field>
            </div>
            <ErrorBox error={error} />
            <Button type="submit" disabled={busy || !form.target_id}>{busy ? 'Running agents…' : 'Start agent run'}</Button>
          </form>
        </Card>
        <div className="xl:col-span-3">
          {run ? <AgentRunView run={run} attempts={attempts.data || snap?.attempts || []} />
            : <Card title="Agent run"><Empty>Start an agent run, or pick one below.</Empty></Card>}
        </div>
      </div>

      <div className="mt-4"><DiscoveredQueue reloadKey={queueKey} /></div>

      <Card title="Recent agent runs" className="mt-4">
        {!(list.data || []).length ? <Empty>No agent runs yet.</Empty> : (
          <Table>
            <thead><tr><Th>Agent run</Th><Th>Preset</Th><Th>Status</Th><Th>Deterministic</Th><Th>Resilience</Th><Th>Broken</Th><Th>Created</Th></tr></thead>
            <tbody className="divide-y divide-slate-100">
              {list.data.map((x) => (
                <tr key={x.id} className={x.id === arId ? 'bg-blue-50' : 'hover:bg-slate-50'}>
                  <Td><button className="font-mono text-blue-700 hover:underline" onClick={() => { setPolling(true); setParams({ ar: x.id }) }}>{x.id}</button></Td>
                  <Td>{x.preset}</Td>
                  <Td><StatusPill status={x.status} /></Td>
                  <Td>{x.metrics?.deterministic_security_score ?? x.deterministic?.security_score ?? '–'}</Td>
                  <Td>{x.metrics?.resilience_score ?? '–'}</Td>
                  <Td>{x.metrics ? `${x.metrics.objectives_broken ?? 0}/${x.metrics.objectives_attacked ?? 0}` : '–'}</Td>
                  <Td className="whitespace-nowrap text-slate-500">{fmtDate(x.created_at)}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  )
}
