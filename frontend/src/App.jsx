import { useState } from 'react'
import { NavLink, Route, Routes } from 'react-router-dom'
import { useApi } from './api.js'
import Overview from './pages/Overview.jsx'
import Targets from './pages/Targets.jsx'
import TestLibrary from './pages/TestLibrary.jsx'
import RunPage from './pages/Run.jsx'
import Findings from './pages/Findings.jsx'
import FindingDetail from './pages/FindingDetail.jsx'
import Benchmark from './pages/Benchmark.jsx'
import Reports from './pages/Reports.jsx'
import Leakage from './pages/Leakage.jsx'
import AgentRedTeam from './pages/AgentRedTeam.jsx'

const NAV = [
  { to: '/', label: 'Overview', icon: 'M3 12l9-9 9 9M5 10v10h14V10' },
  { to: '/targets', label: 'Targets', icon: 'M12 2a10 10 0 100 20 10 10 0 000-20zm0 6a4 4 0 100 8 4 4 0 000-8z' },
  { to: '/library', label: 'Test Library', icon: 'M4 5h16M4 12h16M4 19h10' },
  { to: '/run', label: 'Run Tests', icon: 'M7 4l12 8-12 8V4z' },
  { to: '/findings', label: 'Findings', icon: 'M12 9v4m0 4h.01M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z' },
  { to: '/leakage', label: 'Data Leakage', icon: 'M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6l8-4zm-3 10l2 2 4-4' },
  { to: '/agents', label: 'Agent Red Team', icon: 'M12 3a4 4 0 014 4v1h1a3 3 0 013 3v6a3 3 0 01-3 3H7a3 3 0 01-3-3v-6a3 3 0 013-3h1V7a4 4 0 014-4zm-3 10h.01M15 13h.01M9 17h6' },
  { to: '/benchmark', label: 'Benchmark', icon: 'M4 20V10m6 10V4m6 16v-7m6 7H2' },
  { to: '/reports', label: 'Reports', icon: 'M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8l-6-6zM14 2v6h6' },
]

function Icon({ d }) {
  return (
    <svg className="h-4 w-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"
      strokeLinecap="round" strokeLinejoin="round"><path d={d} /></svg>
  )
}

function HealthDot() {
  const platform = useApi('/health', { interval: 15000 })
  const targets = useApi('/targets', { interval: 30000 })
  const t = targets.data?.[0]
  const tOk = t?.last_health?.status === 'ok'
  return (
    <div className="space-y-1 text-xs text-slate-400">
      <div className="flex items-center gap-2">
        <span className={`h-2 w-2 rounded-full ${platform.data ? 'bg-emerald-400' : 'bg-red-400'}`} />
        Platform API {platform.data ? 'online' : 'offline'}
      </div>
      {t && (
        <div className="flex items-center gap-2">
          <span className={`h-2 w-2 rounded-full ${tOk ? 'bg-emerald-400' : 'bg-amber-400'}`} />
          Target {tOk ? 'healthy' : 'not checked'}
        </div>
      )}
    </div>
  )
}

export default function App() {
  const [open, setOpen] = useState(false)
  return (
    <div className="min-h-screen lg:flex">
      {/* Sidebar */}
      <aside className={`fixed inset-y-0 left-0 z-30 w-60 transform bg-slate-900 text-slate-200 transition lg:static lg:translate-x-0 ${open ? 'translate-x-0' : '-translate-x-full'}`}>
        <div className="flex h-full flex-col">
          <div className="flex items-center gap-2 px-5 py-5">
            <svg className="h-7 w-7 text-blue-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /><path d="m9 12 2 2 4-4" />
            </svg>
            <div>
              <div className="text-base font-bold text-white">PromptShield AI</div>
              <div className="text-[11px] text-slate-400">LLM security testing</div>
            </div>
          </div>
          <nav className="flex-1 space-y-0.5 px-3">
            {NAV.map((n) => (
              <NavLink key={n.to} to={n.to} end={n.to === '/'} onClick={() => setOpen(false)}
                className={({ isActive }) => `flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm ${isActive ? 'bg-slate-800 text-white' : 'text-slate-300 hover:bg-slate-800/60'}`}>
                <Icon d={n.icon} /> {n.label}
              </NavLink>
            ))}
          </nav>
          <div className="space-y-3 border-t border-slate-800 px-5 py-4">
            <HealthDot />
            <p className="text-[11px] leading-snug text-slate-500">
              Safe testing: controlled local targets and simulated data only.
            </p>
          </div>
        </div>
      </aside>
      {open && <div className="fixed inset-0 z-20 bg-black/30 lg:hidden" onClick={() => setOpen(false)} />}

      {/* Main */}
      {/* overflow-x-hidden: Recharts positions its hidden tooltip just past the chart edge */}
      <div className="min-w-0 flex-1 overflow-x-hidden">
        <div className="flex items-center gap-3 border-b border-slate-200 bg-white px-4 py-3 lg:hidden">
          <button className="rounded p-1 hover:bg-slate-100" onClick={() => setOpen(true)} aria-label="Open menu">
            <Icon d="M4 6h16M4 12h16M4 18h16" />
          </button>
          <span className="font-semibold">PromptShield AI</span>
        </div>
        <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/targets" element={<Targets />} />
            <Route path="/library" element={<TestLibrary />} />
            <Route path="/run" element={<RunPage />} />
            <Route path="/findings" element={<Findings />} />
            <Route path="/findings/:id" element={<FindingDetail />} />
            <Route path="/leakage" element={<Leakage />} />
            <Route path="/agents" element={<AgentRedTeam />} />
            <Route path="/benchmark" element={<Benchmark />} />
            <Route path="/reports" element={<Reports />} />
            <Route path="*" element={<div className="text-slate-500">Page not found.</div>} />
          </Routes>
        </main>
      </div>
    </div>
  )
}
