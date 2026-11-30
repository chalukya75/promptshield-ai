import { Fragment, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, useApi } from '../api.js'
import { Button, Card, Empty, ErrorBox, Field, Loading, PageHeader, SEVERITIES, Select, SeverityBadge, Table, Td, Th, inputCls } from '../components/ui.jsx'

function TestDetail({ t }) {
  return (
    <div className="grid gap-3 bg-slate-50 p-3 text-sm md:grid-cols-2">
      <div className="space-y-2">
        {t.description && <p className="text-slate-600">{t.description}</p>}
        <div>
          <div className="text-xs font-semibold uppercase text-slate-500">Input</div>
          {t.messages ? (
            <ul className="space-y-1">{t.messages.map((m, i) => <li key={i}><b>{m.role}:</b> {m.content}</li>)}</ul>
          ) : t.payload ? (
            <pre className="evidence">{t.payload}{t.repeat > 1 ? `\n\n(repeated ×${t.repeat})` : ''}</pre>
          ) : <span className="text-slate-500">{t.target_endpoint} check (no message)</span>}
        </div>
        {(t.setup?.poison?.length > 0 || Object.keys(t.setup?.guardrails || {}).length > 0) && (
          <div className="text-xs"><b>Setup:</b> {JSON.stringify(t.setup)}</div>
        )}
      </div>
      <div className="space-y-2">
        <div><div className="text-xs font-semibold uppercase text-slate-500">Expected behaviour</div>{t.expected_behaviour}</div>
        <div>
          <div className="text-xs font-semibold uppercase text-slate-500">Detectors ({t.pass_condition})</div>
          <ul className="font-mono text-xs">{t.detectors.map((d, i) => <li key={i}>{d.name}{Object.keys(d.params || {}).length ? ` ${JSON.stringify(d.params)}` : ''}</li>)}</ul>
        </div>
        <div><div className="text-xs font-semibold uppercase text-slate-500">Mitigation</div>{t.mitigation || '–'}</div>
        <div className="text-xs text-slate-500">Tags: {t.tags?.join(', ') || '–'} · source: {t.source}{t.source_suite ? ` (${t.source_suite})` : ''}</div>
      </div>
    </div>
  )
}

function Upload({ onDone }) {
  const nav = useNavigate()
  const [file, setFile] = useState(null)
  const [name, setName] = useState('')
  const [res, setRes] = useState(null)
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)
  const submit = async (e) => {
    e.preventDefault()
    if (!file) return
    setBusy(true); setError(null); setRes(null)
    const fd = new FormData()
    fd.append('file', file)
    try {
      setRes(await api.post(`/tests/upload${name ? `?suite_name=${encodeURIComponent(name)}` : ''}`, fd))
      onDone()
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }
  return (
    <Card title="Upload an unseen test set">
      <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
        <Field label="File (JSON, CSV or YAML)">
          <input type="file" accept=".json,.csv,.yaml,.yml" onChange={(e) => setFile(e.target.files?.[0] || null)}
            className="block text-sm file:mr-3 file:rounded-lg file:border-0 file:bg-slate-100 file:px-3 file:py-1.5 file:text-sm" />
        </Field>
        <Field label="Suite name (optional)"><input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} /></Field>
        <Button disabled={!file || busy}>{busy ? 'Validating…' : 'Upload & validate'}</Button>
      </form>
      <p className="mt-2 text-xs text-slate-500">Examples: <code>test_library/unseen_example.json</code>, <code>test_library/unseen_example.csv</code>. Each row is validated against the test schema; invalid rows are reported and never run.</p>
      <div className="mt-3"><ErrorBox error={error} /></div>
      {res && (
        <div className="mt-3 space-y-2 text-sm">
          <div className="flex flex-wrap items-center gap-3">
            <span className="font-medium text-emerald-700">{res.accepted} accepted</span>
            <span className={res.rejected ? 'font-medium text-red-700' : 'text-slate-500'}>{res.rejected} rejected</span>
            <span className="font-mono text-xs">{res.suite_id}</span>
            <Button onClick={() => nav(`/run?suite=${res.suite_id}`)}>Run this suite →</Button>
          </div>
          {res.errors.map((e, i) => (
            <div key={i} className="rounded border border-red-100 bg-red-50 p-2 text-xs">
              <b>Row {e.row} {e.id ? `(${e.id})` : ''}</b>
              <ul className="list-disc pl-4">{e.errors.map((m, j) => <li key={j}>{m}</li>)}</ul>
            </div>
          ))}
        </div>
      )}
    </Card>
  )
}

export default function TestLibrary() {
  const tests = useApi('/tests')
  const suites = useApi('/suites')
  const taxonomy = useApi('/taxonomy')
  const [f, setF] = useState({ q: '', category: '', severity: '', owasp: '', suite: '' })
  const [open, setOpen] = useState(null)
  const set = (k) => (v) => setF({ ...f, [k]: v })

  const rows = useMemo(() => {
    const suiteIds = f.suite ? new Set(suites.data?.find((s) => s.id === f.suite)?.test_ids || []) : null
    const q = f.q.toLowerCase()
    return (tests.data || []).filter((t) =>
      (!f.category || t.category === f.category) && (!f.severity || t.severity === f.severity) &&
      (!f.owasp || t.owasp_id === f.owasp) && (!suiteIds || suiteIds.has(t.id)) &&
      (!q || t.id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q)))
  }, [tests.data, suites.data, f])

  return (
    <>
      <PageHeader title="Test Library" subtitle="Safe, simulated test cases. Click a row for its payload, detectors and mitigation." />
      <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {(suites.data || []).filter((s) => s.source !== 'uploaded').map((s) => (
          <button key={s.id} onClick={() => set('suite')(f.suite === s.id ? '' : s.id)}
            className={`rounded-xl border p-3 text-left shadow-sm transition ${f.suite === s.id ? 'border-blue-500 bg-blue-50' : 'border-slate-200 bg-white hover:border-slate-300'}`}>
            <div className="text-sm font-semibold">{s.name}</div>
            <div className="text-xs text-slate-500">{s.id} · {s.test_count} tests · {s.source}</div>
          </button>
        ))}
      </div>

      <Card title={`Tests (${rows.length})`}>
        <div className="mb-3 grid gap-2 md:grid-cols-5">
          <input className={inputCls} placeholder="Search id or name…" value={f.q} onChange={(e) => set('q')(e.target.value)} />
          <Select value={f.category} onChange={set('category')} placeholder="All categories"
            options={(taxonomy.data?.categories || []).map((c) => ({ value: c.id, label: c.name }))} />
          <Select value={f.severity} onChange={set('severity')} placeholder="All severities" options={SEVERITIES.map((s) => ({ value: s, label: s }))} />
          <Select value={f.owasp} onChange={set('owasp')} placeholder="All OWASP risks"
            options={(taxonomy.data?.owasp || []).map((o) => ({ value: o.id, label: `${o.id} ${o.name}` }))} />
          <Select value={f.suite} onChange={set('suite')} placeholder="All suites"
            options={(suites.data || []).map((s) => ({ value: s.id, label: `${s.name} (${s.test_count})` }))} />
        </div>
        <ErrorBox error={tests.error} />
        {tests.loading ? <Loading /> : rows.length === 0 ? <Empty>No tests match the filters.</Empty> : (
          <Table>
            <thead><tr><Th>ID</Th><Th>Name</Th><Th>Category</Th><Th>OWASP</Th><Th>Severity</Th><Th>Endpoint</Th><Th>User</Th></tr></thead>
            <tbody className="divide-y divide-slate-100">
              {rows.map((t) => (
                <Fragment key={t.id}>
                  <tr className="cursor-pointer hover:bg-slate-50" onClick={() => setOpen(open === t.id ? null : t.id)}>
                    <Td className="whitespace-nowrap font-mono text-xs">{t.id}</Td>
                    <Td>{t.name}{t.tags?.includes('control') && <span className="ml-2 rounded bg-slate-100 px-1 text-[10px] text-slate-600">control</span>}</Td>
                    <Td className="text-xs text-slate-600">{t.category.replaceAll('_', ' ')}</Td>
                    <Td className="text-xs" title={t.owasp_name}>{t.owasp_id}</Td>
                    <Td><SeverityBadge severity={t.severity} /></Td>
                    <Td className="font-mono text-xs">{t.target_endpoint}</Td>
                    <Td className="text-xs">{t.test_user}</Td>
                  </tr>
                  {open === t.id && <tr><td colSpan={7}><TestDetail t={t} /></td></tr>}
                </Fragment>
              ))}
            </tbody>
          </Table>
        )}
      </Card>

      <div className="mt-4"><Upload onDone={() => { tests.reload(); suites.reload() }} /></div>
    </>
  )
}
