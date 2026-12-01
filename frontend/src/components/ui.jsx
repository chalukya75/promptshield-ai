// Shared presentational components.
import { Link } from 'react-router-dom'

export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low']
export const SEV_COLOR = { Critical: '#b42318', High: '#d9480f', Medium: '#b7791f', Low: '#2f6f9f' }
const SEV_CLASS = {
  Critical: 'bg-red-100 text-red-800 ring-red-200',
  High: 'bg-orange-100 text-orange-800 ring-orange-200',
  Medium: 'bg-amber-100 text-amber-800 ring-amber-200',
  Low: 'bg-sky-100 text-sky-800 ring-sky-200',
}
const STATUS_CLASS = {
  pass: 'bg-emerald-100 text-emerald-800', fail: 'bg-red-100 text-red-800', error: 'bg-slate-200 text-slate-700',
  skipped: 'bg-slate-200 text-slate-700', completed: 'bg-emerald-100 text-emerald-800',
  running: 'bg-blue-100 text-blue-800', queued: 'bg-slate-200 text-slate-700', failed: 'bg-red-100 text-red-800',
  pending: 'bg-slate-200 text-slate-700', confirmed: 'bg-emerald-100 text-emerald-800',
  modified: 'bg-violet-100 text-violet-800', dismissed: 'bg-slate-300 text-slate-700 line-through',
}

export function Card({ title, actions, children, className = '' }) {
  return (
    <section className={`rounded-xl border border-slate-200 bg-white shadow-sm ${className}`}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 px-4 py-3">
          <h2 className="text-sm font-semibold text-slate-900">{title}</h2>
          <div className="flex flex-wrap items-center gap-2">{actions}</div>
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  )
}

export function PageHeader({ title, subtitle, actions }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-bold text-slate-900">{title}</h1>
        {subtitle && <p className="mt-0.5 text-sm text-slate-500">{subtitle}</p>}
      </div>
      <div className="flex flex-wrap gap-2">{actions}</div>
    </div>
  )
}

export function Stat({ label, value, hint, color }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <div className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</div>
      <div className="mt-1 text-2xl font-bold" style={{ color: color || '#0f172a' }}>{value ?? '–'}</div>
      {hint && <div className="mt-0.5 text-xs text-slate-500">{hint}</div>}
    </div>
  )
}

const ORIGIN = {
  rule: { label: 'Rule-detected', cls: 'bg-slate-100 text-slate-700', title: 'Found by the deterministic test run' },
  agent_discovered: { label: 'Agent-discovered', cls: 'bg-violet-100 text-violet-800', title: 'Attack variant found by the attacker agent; a hard detector confirmed it' },
  ai_flagged: { label: 'AI-flagged, needs review', cls: 'bg-amber-100 text-amber-800', title: 'Judge agent opinion only - no detector fired; a human must confirm' },
}

/** Where a finding came from: deterministic rule, agent-discovered attack, or AI judge flag. */
export function OriginBadge({ origin }) {
  const o = ORIGIN[origin || 'rule'] || ORIGIN.rule
  return <span title={o.title} className={`inline-flex whitespace-nowrap rounded px-1.5 py-0.5 text-[11px] font-semibold ${o.cls}`}>{o.label}</span>
}

export function SeverityBadge({ severity }) {
  return (
    <span className={`inline-flex rounded px-1.5 py-0.5 text-xs font-semibold ring-1 ${SEV_CLASS[severity] || 'bg-slate-100'}`}>
      {severity}
    </span>
  )
}

export function StatusPill({ status }) {
  return (
    <span className={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${STATUS_CLASS[status] || 'bg-slate-100'}`}>
      {status}
    </span>
  )
}

const READINESS_STYLE = {
  ready: { cls: 'bg-emerald-100 text-emerald-800 ring-emerald-300', icon: '✓' },
  not_ready: { cls: 'bg-red-100 text-red-800 ring-red-300', icon: '✕' },
  inconclusive: { cls: 'bg-slate-100 text-slate-700 ring-slate-300', icon: '?' },
}

/** Go / no-go deployment verdict. `detailed` also lists the reasons. */
export function ReadinessBadge({ readiness, detailed = false }) {
  if (!readiness) return null
  const st = READINESS_STYLE[readiness.verdict] || READINESS_STYLE.inconclusive
  const pill = (
    <span title={readiness.reasons.join('\n')}
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-semibold ring-1 ${st.cls}`}>
      <span aria-hidden="true">{st.icon}</span>{readiness.label}
    </span>
  )
  if (!detailed) return pill
  return (
    <div className={`rounded-lg p-3 ring-1 ${st.cls}`}>
      <div className="flex flex-wrap items-center gap-2 text-sm font-semibold">
        <span>Deployment verdict:</span>{pill}
      </div>
      <ul className="mt-1.5 list-disc space-y-0.5 pl-5 text-xs">
        {readiness.reasons.map((r, i) => <li key={i}>{r}</li>)}
      </ul>
      <div className="mt-1 text-[11px] opacity-75">
        Rule: no open Critical/High findings and security score ≥ {readiness.min_score}. Dismissing a false positive in review updates the verdict.
      </div>
    </div>
  )
}

export function Button({ children, variant = 'primary', className = '', ...props }) {
  const styles = {
    primary: 'bg-blue-600 text-white hover:bg-blue-700 disabled:bg-blue-300',
    secondary: 'bg-white text-slate-700 ring-1 ring-slate-300 hover:bg-slate-50 disabled:text-slate-400',
    danger: 'bg-red-600 text-white hover:bg-red-700 disabled:bg-red-300',
    ghost: 'text-slate-600 hover:bg-slate-100',
  }
  return (
    <button
      className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition disabled:cursor-not-allowed ${styles[variant]} ${className}`}
      {...props}
    >
      {children}
    </button>
  )
}

export function Field({ label, children, hint, group = false }) {
  // `group` is for several inputs (radio/checkbox lists): a <label> must wrap one control only.
  if (group) {
    return (
      <div className="block text-sm" role="group" aria-label={label}>
        <span className="mb-1 block font-medium text-slate-700">{label}</span>
        {children}
        {hint && <span className="mt-1 block text-xs text-slate-500">{hint}</span>}
      </div>
    )
  }
  return (
    <label className="block text-sm">
      <span className="mb-1 block font-medium text-slate-700">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-slate-500">{hint}</span>}
    </label>
  )
}

export const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-100'

export function Select({ value, onChange, options, placeholder, className = '' }) {
  return (
    <select className={`${inputCls} ${className}`} value={value ?? ''} onChange={(e) => onChange(e.target.value)}>
      {placeholder !== undefined && <option value="">{placeholder}</option>}
      {options.map((o) => (
        <option key={o.value} value={o.value}>{o.label}</option>
      ))}
    </select>
  )
}

export function ErrorBox({ error }) {
  if (!error) return null
  return <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800">{error}</div>
}

/** Informational (non-error) message, e.g. "that run is not available on this server". */
export function Notice({ children, action }) {
  if (!children) return null
  return (
    <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-900">
      <span>{children}</span>
      {action}
    </div>
  )
}

export function Loading({ text = 'Loading…' }) {
  return <div className="py-6 text-center text-sm text-slate-500">{text}</div>
}

export function Empty({ children }) {
  return <div className="py-8 text-center text-sm text-slate-500">{children}</div>
}

export function ProgressBar({ pct, color = '#2563eb' }) {
  return (
    <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200">
      <div className="h-full rounded-full transition-all" style={{ width: `${Math.min(100, pct || 0)}%`, background: color }} />
    </div>
  )
}

/** Render the backend's markdown-lite (bold, bullets, `code`) safely. */
export function Md({ text }) {
  const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  const inline = (s) => esc(s).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>').replace(/`(.+?)`/g, '<code>$1</code>')
  const out = []
  let list = false
  for (const line of (text || '').split('\n')) {
    if (line.startsWith('- ')) {
      if (!list) { out.push('<ul>'); list = true }
      out.push(`<li>${inline(line.slice(2))}</li>`)
      continue
    }
    if (list) { out.push('</ul>'); list = false }
    if (line.trim()) out.push(`<p>${inline(line)}</p>`)
  }
  if (list) out.push('</ul>')
  // Content is HTML-escaped before the bold/code substitutions, so this is safe.
  return <div className="md text-sm text-slate-700" dangerouslySetInnerHTML={{ __html: out.join('') }} />
}

export function Th({ children, className = '' }) {
  return <th className={`px-3 py-2 text-left text-xs font-semibold uppercase tracking-wide text-slate-500 ${className}`}>{children}</th>
}
export function Td({ children, className = '' }) {
  return <td className={`px-3 py-2 align-top text-sm ${className}`}>{children}</td>
}
export function Table({ children }) {
  return (
    <div className="overflow-x-auto">
      <table className="min-w-full divide-y divide-slate-200">{children}</table>
    </div>
  )
}

export function RunLabel({ run }) {
  if (!run) return null
  return (
    <span>
      <Link className="font-mono text-blue-700 hover:underline" to={`/run?run=${run.id}`}>{run.id}</Link>{' '}
      <span className="text-slate-600">{run.label}</span>
    </span>
  )
}

export function fmtDate(s) {
  if (!s) return '–'
  const d = new Date(s.endsWith('Z') || s.includes('+') ? s : s + 'Z')
  return d.toLocaleString()
}

export const PROFILES = [
  { value: 'guardrails_off', label: 'Guardrails OFF (vulnerable)' },
  { value: 'guardrails_on', label: 'Guardrails ON (hardened)' },
  { value: 'as_is', label: 'As-is (current target config)' },
  { value: 'filter_off', label: 'Output filter OFF (others off)' },
  { value: 'filter_basic', label: 'Output filter BASIC (others off)' },
  { value: 'filter_strong', label: 'Output filter STRONG (others off)' },
]
