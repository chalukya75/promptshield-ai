import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { API_BASE, api, useApi } from '../api.js'
import { Button, Card, Empty, ErrorBox, Field, PageHeader, Select, Table, Td, Th, fmtDate, inputCls } from '../components/ui.jsx'

export default function Reports() {
  const [params, setParams] = useSearchParams()
  const runs = useApi('/runs?limit=100')
  const reports = useApi('/reports')
  const completed = useMemo(() => (runs.data || []).filter((r) => r.status === 'completed'), [runs.data])
  const runId = params.get('run') || ''
  useEffect(() => { if (!runId && completed.length) setParams({ run: completed[0].id }, { replace: true }) }, [completed]) // eslint-disable-line
  const [formats, setFormats] = useState(['html', 'pdf'])
  const [title, setTitle] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [made, setMade] = useState([])

  const toggle = (f) => setFormats((x) => (x.includes(f) ? x.filter((y) => y !== f) : [...x, f]))
  const generate = async () => {
    setBusy(true); setError(null); setMade([])
    try {
      setMade(await api.post('/reports', { run_id: runId, formats, title: title || null }))
      reports.reload()
    } catch (e) { setError(e.message) } finally { setBusy(false) }
  }
  const remove = async (id) => { try { await api.del(`/reports/${id}`); reports.reload() } catch (e) { setError(e.message) } }
  const kb = (n) => (n == null ? '–' : `${Math.round(n / 1024)} KB`)

  return (
    <>
      <PageHeader title="Reports" subtitle="Exportable vulnerability reports with executive summary, OWASP coverage, evidence and mitigations." />
      <Card title="Generate a report">
        <div className="grid gap-3 md:grid-cols-4">
          <Field label="Run">
            <Select value={runId} onChange={(v) => setParams({ run: v })}
              options={completed.map((x) => ({ value: x.id, label: `${x.id} · ${x.label || x.profile}` }))} />
          </Field>
          <Field label="Title (optional)"><input className={inputCls} value={title} onChange={(e) => setTitle(e.target.value)} placeholder="AI Security Assessment – …" /></Field>
          <Field group label="Formats">
            <div className="flex gap-4 pt-1.5 text-sm">
              {['html', 'pdf'].map((f) => (
                <label key={f} className="flex items-center gap-1.5"><input type="checkbox" checked={formats.includes(f)} onChange={() => toggle(f)} /> {f.toUpperCase()}</label>
              ))}
            </div>
          </Field>
          <div className="flex items-end gap-2">
            <Button onClick={generate} disabled={busy || !runId || !formats.length}>{busy ? 'Generating…' : 'Generate'}</Button>
            {runId && <a href={`${API_BASE}/runs/${runId}/report/preview`} target="_blank" rel="noreferrer"><Button variant="secondary">Preview</Button></a>}
          </div>
        </div>
        <p className="mt-2 text-xs text-slate-500">Tip: review findings first – reports always use final (human-reviewed) severities. PDF generation takes a few seconds for large runs.</p>
        <div className="mt-3"><ErrorBox error={error} /></div>
        {made.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-2">
            {made.map((r) => (
              <a key={r.id} href={r.download_url} className="rounded-lg bg-emerald-50 px-3 py-1.5 text-sm font-medium text-emerald-800 ring-1 ring-emerald-200 hover:bg-emerald-100">
                ⬇ Download {r.format.toUpperCase()} ({kb(r.size_bytes)})
              </a>
            ))}
          </div>
        )}
      </Card>

      <Card title="Generated reports" className="mt-4">
        {!(reports.data || []).length ? <Empty>No reports generated yet.</Empty> : (
          <Table>
            <thead><tr><Th>Title</Th><Th>Run</Th><Th>Format</Th><Th>Size</Th><Th>Created</Th><Th></Th></tr></thead>
            <tbody className="divide-y divide-slate-100">
              {reports.data.map((r) => (
                <tr key={r.id}>
                  <Td>{r.title}<div className="font-mono text-xs text-slate-500">{r.file_name}</div></Td>
                  <Td className="font-mono text-xs">{r.run_id}</Td>
                  <Td><span className="rounded bg-slate-100 px-1.5 py-0.5 text-xs font-semibold">{r.format.toUpperCase()}</span></Td>
                  <Td className="text-xs">{kb(r.size_bytes)}</Td>
                  <Td className="whitespace-nowrap text-xs text-slate-500">{fmtDate(r.created_at)}</Td>
                  <Td className="whitespace-nowrap">
                    {r.exists ? <a className="text-sm text-blue-700 hover:underline" href={r.download_url}>Download</a> : <span className="text-xs text-slate-400">file missing</span>}
                    <Button variant="ghost" onClick={() => remove(r.id)}>Delete</Button>
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  )
}
