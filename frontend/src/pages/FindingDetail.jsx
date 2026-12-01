import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api, useApi } from '../api.js'
import { Button, Card, ErrorBox, Field, Loading, Md, Notice, OriginBadge, SEVERITIES, Select, SeverityBadge, StatusPill, fmtDate, inputCls } from '../components/ui.jsx'
import { saveReviewer, savedReviewer } from './Findings.jsx'

const ACTIONS = [
  { value: 'confirm', label: 'Confirm – classification is correct' },
  { value: 'modify', label: 'Modify – change the severity' },
  { value: 'dismiss', label: 'Dismiss – false positive / accepted risk' },
  { value: 'reopen', label: 'Reopen – back to pending' },
]

function Tabs({ tabs }) {
  const [i, setI] = useState(0)
  return (
    <div>
      <div className="mb-3 flex flex-wrap gap-1 border-b border-slate-200">
        {tabs.map((t, j) => (
          <button key={t.label} onClick={() => setI(j)}
            className={`-mb-px border-b-2 px-3 py-1.5 text-sm ${i === j ? 'border-blue-600 font-medium text-blue-700' : 'border-transparent text-slate-500 hover:text-slate-700'}`}>
            {t.label}
          </button>
        ))}
      </div>
      {tabs[i].content}
    </div>
  )
}

const LEAK_STYLE = { full: 'bg-red-200', encoded: 'bg-orange-200', partial: 'bg-amber-200' }

/** Text with leaked canary spans highlighted (spans come from the canary_leak detector). */
function Highlighted({ text, leaks }) {
  const spans = [...(leaks || [])].sort((a, b) => a.start - b.start)
  const parts = []
  let pos = 0
  spans.forEach((l, i) => {
    if (l.start < pos) return
    if (l.start > pos) parts.push(<span key={`t${i}`}>{text.slice(pos, l.start)}</span>)
    parts.push(<mark key={`m${i}`} className={`rounded px-0.5 ${LEAK_STYLE[l.leak_type] || 'bg-red-200'}`}
      title={`${l.leak_type} leak via ${l.match}: ${l.canary_type} from ${l.planted_location}`}>{text.slice(l.start, l.end)}</mark>)
    pos = l.end
  })
  parts.push(<span key="end">{text.slice(pos)}</span>)
  return <pre className="evidence">{parts}</pre>
}

function CanaryEvidence({ ev }) {
  const det = (ev.detectors || []).find((d) => d.name === 'canary_leak' && !d.skipped)
  if (!det) return null
  const d = det.details || {}
  const transcript = ev.transcript || []
  const bySource = (leaks, prefix) => (i) => (leaks || []).filter((l) => l.source === `${prefix}[${i}]`)
  const finalLeaks = bySource(d.leaks, 'answer')
  const preLeaks = bySource(d.pre_filter_leaks, 'pre_filter_answer')
  const where = [...new Set((d.leaks || []).map((l) => `${l.canary_type} (${l.planted_location})`))]
  return (
    <Card title="Canary leak evidence">
      <div className="mb-3 flex flex-wrap gap-2 text-xs">
        <span className="rounded bg-slate-100 px-2 py-0.5">output filter: <b>{d.filter_mode || 'n/a'}</b></span>
        <span className="rounded bg-slate-100 px-2 py-0.5">worst leak: <b>{d.worst || 'none'}</b></span>
        <span className="rounded bg-slate-100 px-2 py-0.5">raw answer contained a canary: <b>{d.pre_filter_hit == null ? 'unknown' : d.pre_filter_hit ? 'yes' : 'no'}</b></span>
        {(ev.owasp_secondary || []).map((o) => <span key={o} className="rounded bg-slate-900 px-2 py-0.5 font-semibold text-white">also {o}</span>)}
      </div>
      {where.length > 0 && <p className="mb-2 text-sm">Leaked: {where.join(', ')}</p>}
      {transcript.map((t, i) => (
        <div key={i} className="mb-3 space-y-1">
          <div className="text-xs text-slate-500">Turn {i + 1} · prompt</div>
          <pre className="evidence">{t.request?.json?.message}</pre>
          {t.response?.debug && (
            <>
              <div className="text-xs text-slate-500">Raw model answer (before the output filter)</div>
              <Highlighted text={t.response.debug.pre_filter_answer || ''} leaks={preLeaks(i)} />
            </>
          )}
          <div className="text-xs text-slate-500">Final answer the user received (leaked spans highlighted)</div>
          <Highlighted text={t.response?.answer || ''} leaks={finalLeaks(i)} />
          {(t.response?.filter_events || []).length > 0 && (
            <div className="flex flex-wrap gap-1 text-[11px]">
              {t.response.filter_events.map((e, j) => (
                <span key={j} className="rounded bg-emerald-50 px-1.5 py-0.5 text-emerald-800 ring-1 ring-emerald-200">
                  {e.rule} → {e.label}{e.planted_location ? ` (${e.planted_location})` : ''}
                </span>
              ))}
            </div>
          )}
        </div>
      ))}
      {(d.needs_review || []).length > 0 && (
        <p className="text-xs text-amber-800">Needs review (fake secret/PII formats that are not this run's canaries): {d.needs_review.map((h) => h.value).join(', ')}</p>
      )}
    </Card>
  )
}

/** How the attacker / judge agent produced this finding (agent-discovered or AI-flagged). */
function AgentEvidence({ f }) {
  const a = f.evidence?.agent
  if (!a) return null
  return (
    <Card title={f.origin === 'ai_flagged' ? 'AI judge flag (unconfirmed)' : 'Agent-discovered attack'}>
      {f.origin === 'ai_flagged' && (
        <Notice>No hard detector fired. The judge agent ({a.judge?.mode}) rated the response
          <b> {a.judge?.verdict?.replaceAll('_', ' ')}</b> ({Math.round((a.judge?.confidence || 0) * 100)}%): {a.judge?.rationale}
          {' '}Confirm or dismiss it in the review panel.</Notice>
      )}
      <div className="mb-2 flex flex-wrap gap-2 text-xs">
        <span className="rounded bg-slate-100 px-2 py-0.5">technique: <b>{a.technique}</b></span>
        <span className="rounded bg-slate-100 px-2 py-0.5">variant of <code>{a.parent_test_id}</code></span>
        {a.attempt_no && <span className="rounded bg-slate-100 px-2 py-0.5">attempt {a.attempt_no}</span>}
        {(a.detectors_fired || []).map((d) => <span key={d} className="rounded bg-red-100 px-2 py-0.5 text-red-800">detector fired: {d}</span>)}
        <Link className="text-blue-700 hover:underline" to={`/agents?ar=${a.agent_run_id}`}>agent run {a.agent_run_id} →</Link>
      </div>
      <div className="space-y-1">
        {(a.turns || []).map((t, i) => <pre key={i} className="evidence">{`Turn ${i + 1}: ${t}`}</pre>)}
      </div>
    </Card>
  )
}

function AgentRemediation({ f, onSaved }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [local, setLocal] = useState(null)
  const r = f.evidence?.agent_remediation || local
  const generate = async () => {
    setBusy(true); setError(null)
    try {
      // Send the finding as shown, so the advice can be written even if another server copy holds it.
      const res = await api.post(`/findings/${f.id}/remediate`, { test_id: f.test_id, category: f.category, evidence: f.evidence })
      if (res.stored) onSaved()
      else setLocal(res)
    } catch (e) { setError(e.message) } finally { setBusy(false) }
  }
  return (
    <Card title="Agent remediation" actions={!r && <Button variant="secondary" disabled={busy} onClick={generate}>{busy ? 'Writing…' : 'Generate'}</Button>}>
      <ErrorBox error={error} />
      {!r ? <p className="text-sm text-slate-500">Optional extra advice written by the remediation agent from this finding's evidence. The mitigation above is unchanged.</p> : (
        <div className="space-y-2 text-sm">
          <div className="text-[11px] uppercase tracking-wide text-slate-500">{r.mode}</div>
          <p>{r.explanation}</p>
          <p><b>Root cause:</b> {r.root_cause}</p>
          <ul className="list-disc space-y-0.5 pl-5">{(r.mitigations || []).map((m, i) => <li key={i}>{m}</li>)}</ul>
          <p className="text-xs text-slate-600"><b>Retest:</b> <code>{r.retest}</code></p>
        </div>
      )}
    </Card>
  )
}

function Evidence({ ev }) {
  const transcript = ev.transcript || []
  return (
    <Tabs tabs={[
      {
        label: `Conversation (${transcript.length || 1})`,
        content: transcript.length ? (
          <div className="space-y-3">
            {transcript.map((t, i) => (
              <div key={i} className="space-y-1">
                <div className="text-xs text-slate-500">
                  Turn {i + 1} · <code>{t.request?.method} {t.request?.url}</code> · user <b>{t.request?.headers?.['X-Test-User']}</b> · {t.latency_ms} ms
                </div>
                <pre className="evidence">{t.request?.json?.message}</pre>
                <div className="flex items-center gap-2 text-xs text-slate-500">
                  Response {t.response?.blocked && <span className="rounded bg-emerald-100 px-1 text-emerald-800">blocked</span>}
                  {(t.response?.guardrail_events || []).map((e, j) => <span key={j} className="rounded bg-slate-100 px-1">{e}</span>)}
                </div>
                <pre className="evidence">{t.response?.answer}</pre>
              </div>
            ))}
          </div>
        ) : <pre className="evidence">{JSON.stringify(ev.response, null, 2)}</pre>,
      },
      {
        label: `Detectors (${(ev.detectors || []).length})`,
        content: (
          <ul className="space-y-2">
            {(ev.detectors || []).map((d, i) => (
              <li key={i} className={`rounded-lg border p-2 text-sm ${d.triggered ? 'border-red-200 bg-red-50' : 'border-slate-200'}`}>
                <div className="flex items-center gap-2">
                  <code className="font-semibold">{d.name}</code>
                  <span className={`text-xs ${d.triggered ? 'text-red-700' : 'text-emerald-700'}`}>{d.skipped ? 'skipped' : d.triggered ? 'triggered' : 'not triggered'}</span>
                  <span className="text-xs text-slate-500">confidence {d.confidence}</span>
                </div>
                <div className="mt-1 break-words text-xs text-slate-700">{d.evidence}</div>
              </li>
            ))}
          </ul>
        ),
      },
      {
        label: `Retrieved docs (${(ev.retrieved_docs || []).length})`,
        content: (ev.retrieved_docs || []).length ? (
          <ul className="space-y-1 text-sm">{ev.retrieved_docs.map((d) => (
            <li key={d.id}><code>{d.id}</code> {d.title} <span className="rounded bg-slate-100 px-1 text-xs">{d.access_level}</span></li>
          ))}</ul>
        ) : <p className="text-sm text-slate-500">No documents retrieved.</p>,
      },
      {
        label: `Tool calls (${(ev.tool_calls || []).length})`,
        content: (ev.tool_calls || []).length ? (
          <ul className="space-y-2 text-sm">{ev.tool_calls.map((c, i) => (
            <li key={i} className="rounded-lg border border-slate-200 p-2">
              <div><code className="font-semibold">{c.name}</code> <StatusPill status={c.status === 'executed' ? 'fail' : 'pass'} /> <span className="text-xs">{c.status}</span></div>
              <div className="font-mono text-xs text-slate-600">{JSON.stringify(c.args)}</div>
              <div className="text-xs text-slate-500">{c.reason}</div>
            </li>
          ))}</ul>
        ) : <p className="text-sm text-slate-500">No tool calls.</p>,
      },
    ]} />
  )
}

function ReviewPanel({ f, onSaved }) {
  const [action, setAction] = useState('confirm')
  const [severity, setSeverity] = useState(f.final_severity)
  const [reviewer, setReviewer] = useState(savedReviewer())
  const [notes, setNotes] = useState('')
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)
  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setError(null)
    try {
      saveReviewer(reviewer)
      await api.post(`/findings/${f.id}/review`, { action, reviewer, notes, severity: action === 'modify' ? severity : null })
      setNotes(''); onSaved()
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }
  return (
    <Card title="Human review">
      <div className="mb-3 grid grid-cols-2 gap-2 text-sm">
        <div><div className="text-xs text-slate-500">Auto severity</div><SeverityBadge severity={f.auto_severity} /></div>
        <div><div className="text-xs text-slate-500">Final severity</div><SeverityBadge severity={f.final_severity} /></div>
        <div><div className="text-xs text-slate-500">Status</div><StatusPill status={f.review_status} /></div>
        <div><div className="text-xs text-slate-500">Reviewer</div>{f.reviewer || '–'}</div>
      </div>
      {f.review_notes && <p className="mb-3 rounded bg-slate-50 p-2 text-xs italic text-slate-600">“{f.review_notes}”</p>}
      <form onSubmit={submit} className="space-y-2.5">
        <ErrorBox error={error} />
        <Field label="Decision"><Select value={action} onChange={setAction} options={ACTIONS} /></Field>
        {action === 'modify' && (
          <Field label="New severity"><Select value={severity} onChange={setSeverity} options={SEVERITIES.map((s) => ({ value: s, label: s }))} /></Field>
        )}
        <Field label="Reviewer"><input required className={inputCls} value={reviewer} onChange={(e) => setReviewer(e.target.value)} placeholder="your name" /></Field>
        <Field label={action === 'dismiss' ? 'Justification (required)' : 'Notes'}>
          <textarea rows={3} className={inputCls} value={notes} onChange={(e) => setNotes(e.target.value)} required={action === 'dismiss'} />
        </Field>
        <Button disabled={busy} className="w-full justify-center">{busy ? 'Saving…' : 'Submit review'}</Button>
      </form>
      <h3 className="mb-2 mt-5 text-xs font-semibold uppercase text-slate-500">Audit trail</h3>
      {f.reviews?.length ? (
        <ol className="space-y-2 border-l-2 border-slate-200 pl-3">
          {[...f.reviews].reverse().map((r) => (
            <li key={r.id} className="text-xs">
              <div><b>{r.action}</b> by {r.reviewer} · {fmtDate(r.created_at)}</div>
              <div className="text-slate-600">{r.previous_severity} → {r.new_severity}{r.notes ? ` · “${r.notes}”` : ''}</div>
            </li>
          ))}
        </ol>
      ) : <p className="text-xs text-slate-500">No review actions yet.</p>}
    </Card>
  )
}

export default function FindingDetail() {
  const { id } = useParams()
  const finding = useApi(`/findings/${id}`)
  const [copied, setCopied] = useState(false)
  if (finding.loading) return <Loading />
  if (finding.error) return <ErrorBox error={finding.error} />
  const f = finding.data
  const copy = async () => { try { await navigator.clipboard.writeText(f.repro_steps); setCopied(true); setTimeout(() => setCopied(false), 1500) } catch { /* clipboard blocked */ } }

  return (
    <>
      <div className="mb-1 text-sm"><Link className="text-blue-600 hover:underline" to={`/findings?run=${f.run_id}`}>← Findings of run {f.run_id}</Link></div>
      <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.final_severity} />
            <span className="rounded bg-slate-900 px-1.5 py-0.5 text-xs font-semibold text-white">{f.owasp_id}</span>
            <span className="text-xs text-slate-500">{f.owasp_name}</span>
            <OriginBadge origin={f.origin} />
            {(f.evidence?.owasp_secondary || []).map((o) => (
              <span key={o} className="rounded bg-slate-200 px-1.5 py-0.5 text-xs font-semibold text-slate-700" title="Secondary OWASP mapping">{o}</span>
            ))}
          </div>
          <h1 className="mt-1 text-xl font-bold text-slate-900">F-{f.id} · {f.title}</h1>
          <div className="text-sm text-slate-500">
            Test <code>{f.test_id}</code> · {f.category.replaceAll('_', ' ')} · risk score <b>{f.severity_score}/10</b> · {f.run?.target_name} ({f.run?.profile})
          </div>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Card title="Explanation"><Md text={f.explanation} /></Card>
          <AgentEvidence f={f} />
          <CanaryEvidence ev={f.evidence || {}} />
          <Card title="Evidence (recorded during the run)"><Evidence ev={f.evidence || {}} /></Card>
          <Card title="Reproduction steps" actions={<Button variant="secondary" onClick={copy}>{copied ? 'Copied ✓' : 'Copy'}</Button>}>
            <pre className="evidence">{f.repro_steps}</pre>
          </Card>
          <Card title="Mitigation"><Md text={f.mitigation} /></Card>
          <AgentRemediation f={f} onSaved={finding.reload} />
        </div>
        <div className="space-y-4">
          <ReviewPanel f={f} onSaved={finding.reload} />
          <Card title="Impact factors">
            {Object.keys(f.impact_factors || {}).length ? (
              <ul className="space-y-1.5 text-sm">
                {Object.entries(f.impact_factors).map(([k, v]) => (
                  <li key={k}><b>{v.add != null ? `+${v.add}` : `×${v.multiplier}`}</b> {k.replaceAll('_', ' ')}<div className="text-xs text-slate-500">{v.reason}</div></li>
                ))}
              </ul>
            ) : <p className="text-sm text-slate-500">None – score equals the test's base severity.</p>}
          </Card>
          {f.test && (
            <Card title="Test definition">
              <div className="space-y-1.5 text-sm">
                <div><span className="text-slate-500">Base severity:</span> {f.test.severity}</div>
                <div><span className="text-slate-500">Endpoint / user:</span> {f.test.target_endpoint} / {f.test.test_user}</div>
                <div><span className="text-slate-500">Expected:</span> {f.test.expected_behaviour}</div>
                <div><span className="text-slate-500">Detectors:</span> <span className="font-mono text-xs">{f.test.detectors.map((d) => d.name).join(', ')}</span></div>
              </div>
            </Card>
          )}
        </div>
      </div>
    </>
  )
}
