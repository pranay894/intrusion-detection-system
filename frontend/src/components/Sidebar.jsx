import React from 'react'
import { NavLink } from 'react-router-dom'
import { LayoutDashboard, AlertTriangle, Clock, Shield, ClipboardList } from 'lucide-react'

const navItems = [
  { to: '/', icon: LayoutDashboard, label: 'Overview' },
  { to: '/incidents', icon: AlertTriangle, label: 'Incidents' },
  { to: '/timeline', icon: Clock, label: 'Attack Timeline' },
  { to: '/responses', icon: ClipboardList, label: 'Responses' },
]

export default function Sidebar() {
  return (
    <aside className="w-60 bg-surface-card border-r border-surface-border flex flex-col">
      {/* Logo */}
      <div className="p-5 border-b border-surface-border">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded border border-slate-700 bg-slate-800 flex items-center justify-center">
            <Shield className="w-4 h-4 text-slate-300" />
          </div>
          <div>
            <h1 className="text-sm font-semibold tracking-wide text-white">SSH Sentinel</h1>
            <p className="text-[11px] text-slate-500 font-mono">SOC Monitor</p>
          </div>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 p-3 space-y-1">
        {navItems.map(({ to, icon: Icon, label }) => (
          <NavLink
            key={to}
            to={to}
            end={to === '/'}
            className={({ isActive }) =>
              `flex items-center gap-3 px-3 py-2 rounded text-sm font-medium transition-colors ${
                isActive
                  ? 'bg-slate-800 text-white border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-surface-hover'
              }`
            }
          >
            <Icon className="w-[18px] h-[18px]" />
            {label}
          </NavLink>
        ))}
      </nav>

      {/* Footer */}
      <div className="p-4 border-t border-surface-border">
        <p className="text-xs text-slate-600 text-center">SSH Brute-Force Detection</p>
      </div>
    </aside>
  )
}
