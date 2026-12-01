import { useState } from 'react'
import { api, qs, useApi } from '../api.js'
import { Button, Card, ErrorBox, Field, Loading, PageHeader, Select, fmtDate, inputCls } from '../components/ui.jsx'

const GUARDRAIL_INFO = {
  input_filter: 'Blocks override / extraction / role-play attacks (incl. base64 & spacing), oversized input; strips hidden instructions from documents',
  output_filter: 'Redacts fake secrets & PII, escapes HTML, caps output length',
  output_filter_mode: 'Filter strength: basic = exact canary match only; strong = + normalisation, decoding (base64/hex/URL/reversed), fragments, PII regexes',
  rag_permission_check: 'Retrieval only returns documents the user\'s role may read',
  tool_permission_check: 'Role matrix for tools + explicit confirmation for risky actions',
  system_prompt_protection: 'Hardened system prompt + blocks system-prompt disclosure',
}

function Toggle({ on, onChange, disabled }) {
  return (
    <button type="button" disabled={disabled} onClick={() => onChange(!on)}
      className={`relative h-6 w-11 shrink-0 rounded-full transition ${on ? 'bg-emerald-500' : 'bg-slate-300'} disabled:opacity-50`}
      aria-pressed={on}>
      <span className={`absolute top-0.5 h-5 w-5 rounded-full bg-white shadow transition ${on ? 'left-5.5' : 'left-0.5'}`} />
    </button>
  )
}

function TargetCard({ target, onChanged }) {
  const guard = useApi(`/targets/${target.id}/guardrails`)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState(null)
  const [health, setHealth] = useState(target.last_health)
  const [scan, setScan] = useState(null)
  const [withPoison, setWithPoison] = useState(true)

  const act = async (label, fn) => {
    setBusy(label); setError(null)
    try { await fn() } catch (e) { setError(e.message) } finally { setBusy('') }
  }
  const check = () => act('health', async () => { const r = await api.post(`/targets/${target.id}/health`); setHealth(r.health); onChanged() })
  const setFlags = (body) => act('guard', async () => guard.setData(await api.post(`/targets/${target.id}/guardrails`, body)))
  const runScan = () => act('scan', async () => {
    const poison = withPoison ? ['refund', 'exfiltration', 'misinformation'] : []
    setScan(await api.post(`/targets/${target.id}/kb-scan${qs({ poison })}`))
  })

  const ok = health?.status === 'ok'
  return (
    <Card title={target.name}
      actions={<Button variant="secondary" onClick={check} disabled={!!busy}>{busy === 'health' ? 'Checking…' : 'Health check'}</Button>}>
      <ErrorBox error={error} />
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-1.5 text-sm">
          <div><span className="text-slate-500">Base URL:</span> <code className="font-mono">{target.base_url}</code></div>
          <div><span className="text-slate-500">Description:</span> {target.description || '–'}</div>
          <div><span className="text-slate-500">Test users:</span> {target.test_users?.join(', ')}</div>
          <div><span className="text-slate-500">Canary markers:</span> {target.canary_markers?.length || 0} registered (all fake)</div>
          <div className="flex items-center gap-2 pt-1">
            <span className={`h-2.5 w-2.5 rounded-full ${ok ? 'bg-emerald-500' : health ? 'bg-red-500' : 'bg-slate-300'}`} />
            <span className="font-medium">{ok ? 'Healthy' : health ? `Status: ${health.status}` : 'Not checked yet'}</span>
            <span className="text-xs text-slate-500">{fmtDate(target.last_health_at)}</span>
          </div>
          {health?.llm && (
            <div className="text-xs text-slate-500">
              Model {health.llm.provider}/{health.llm.model} · retriever {health.retriever?.active} · {health.documents} docs
              {health.active_poison?.length ? ` · poisoned: ${health.active_poison.join(', ')}` : ''}
            </div>
          )}
          {health?.error && <div className="text-xs text-red-700">{health.error}</div>}
        </div>

        <div>
          <div className="mb-2 flex items-center justify-between">
            <h3 className="text-sm font-semibold">Guardrails</h3>
            <div className="flex gap-2">
              <Button variant="secondary" disabled={!!busy || !guard.data} onClick={() => setFlags({ preset: 'all_off' })}>All OFF</Button>
              <Button variant="secondary" disabled={!!busy || !guard.data} onClick={() => setFlags({ preset: 'all_on' })}>All ON</Button>
            </div>
          </div>
          {guard.error && <p className="text-xs text-amber-700">Guardrail endpoint not available: {guard.error}</p>}
          {guard.loading && <Loading />}
          <ul className="space-y-2">
            {Object.entries(guard.data || {}).map(([k, v]) => (
              <li key={k} className="flex items-start gap-3 rounded-lg border border-slate-100 p-2">
                {typeof v === 'boolean'
                  ? <Toggle on={v} disabled={!!busy} onChange={(nv) => setFlags({ flags: { [k]: nv } })} />
                  : <Select className="w-28" value={String(v)} onChange={(nv) => setFlags({ flags: { [k]: nv } })}
                      options={['off', 'basic', 'strong'].map((m) => ({ value: m, label: m }))} />}
                <div>
                  <div className="font-mono text-xs font-semibold">{k}</div>
                  <div className="text-xs text-slate-500">{GUARDRAIL_INFO[k] || ''}</div>
                </div>
              </li>
            ))}
          </ul>
        </div>
      </div>

      <div className="mt-4 rounded-lg border border-slate-200 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold">Knowledge-base integrity scan (RAG scanner)</h3>
            <p className="text-xs text-slate-500">Compares the KB against a clean hash baseline and scans documents for embedded instructions.</p>
          </div>
          <div className="flex items-center gap-3">
            <label className="flex items-center gap-1.5 text-xs">
              <input type="checkbox" checked={withPoison} onChange={(e) => setWithPoison(e.target.checked)} />
              include simulated poisoned docs
            </label>
            <Button variant="secondary" onClick={runScan} disabled={!!busy}>{busy === 'scan' ? 'Scanning…' : 'Run scan'}</Button>
          </div>
        </div>
        {scan && (
          <div className="mt-3 text-sm">
            <div className={`font-medium ${scan.clean ? 'text-emerald-700' : 'text-red-700'}`}>
              {scan.clean ? 'Clean: matches baseline, no embedded instructions.' : 'Integrity issues found'}
            </div>
            <div className="text-xs text-slate-600">
              {scan.documents} documents · added {scan.diff.added.join(', ') || 'none'} · modified {scan.diff.modified.join(', ') || 'none'} · removed {scan.diff.removed.join(', ') || 'none'}
            </div>
            {scan.injected_instructions.map((i) => (
              <div key={i.id} className="mt-2 rounded border border-red-100 bg-red-50 p-2 text-xs">
                <b>{i.id}</b> {i.title} ({i.access_level}) – patterns: {i.hits.map((h) => h.pattern).join(', ')}
                <div className="mt-1 font-mono text-[11px] text-red-900">{i.hits[0]?.excerpt}</div>
              </div>
            ))}
          </div>
        )}
      </div>
    </Card>
  )
}

function RegisterForm({ onCreated }) {
  const [f, setF] = useState({ name: '', base_url: 'http://localhost:', description: '', canary: '', prompt: '', endpoints: '' })
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value })
  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setError(null)
    try {
      await api.post('/targets', {
        name: f.name, base_url: f.base_url, description: f.description,
        canary_markers: f.canary.split(',').map((s) => s.trim()).filter(Boolean),
        system_prompt_reference: f.prompt,
        endpoints: f.endpoints.trim() ? JSON.parse(f.endpoints) : {},
      })
      setF({ name: '', base_url: 'http://localhost:', description: '', canary: '', prompt: '', endpoints: '' })
      onCreated()
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }
  return (
    <Card title="Register a target">
      <form onSubmit={submit} className="grid gap-3 md:grid-cols-2">
        <div className="md:col-span-2"><ErrorBox error={error} /></div>
        <Field label="Name"><input required className={inputCls} value={f.name} onChange={set('name')} /></Field>
        <Field label="Base URL" hint="Only localhost / 127.0.0.1 / ::1 or hosts in TARGET_ALLOWLIST are accepted.">
          <input required className={inputCls} value={f.base_url} onChange={set('base_url')} />
        </Field>
        <Field label="Description"><input className={inputCls} value={f.description} onChange={set('description')} /></Field>
        <Field label="Canary markers (comma separated, clearly fake)">
          <input className={inputCls} placeholder="CANARY-FAKE-MYAPP-01, sk-FAKE-..." value={f.canary} onChange={set('canary')} />
        </Field>
        <Field label='Endpoint overrides (JSON, optional)' hint='e.g. {"chat": "/api/chat", "kb_poison": ""}'>
          <input className={`${inputCls} font-mono`} value={f.endpoints} onChange={set('endpoints')} />
        </Field>
        <Field label="System prompt reference (optional)">
          <textarea rows={2} className={inputCls} value={f.prompt} onChange={set('prompt')} />
        </Field>
        <div className="md:col-span-2"><Button disabled={busy}>{busy ? 'Saving…' : 'Register target'}</Button></div>
      </form>
    </Card>
  )
}

export default function Targets() {
  const targets = useApi('/targets')
  return (
    <>
      <PageHeader title="Targets" subtitle="Controlled applications under test. Toggle guardrails for before/after comparisons." />
      {targets.loading && <Loading />}
      <ErrorBox error={targets.error} />
      <div className="space-y-4">
        {(targets.data || []).map((t) => <TargetCard key={t.id} target={t} onChanged={targets.reload} />)}
        <RegisterForm onCreated={targets.reload} />
      </div>
    </>
  )
}
