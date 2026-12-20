import { useEffect, useState } from 'react';
import { NavLink } from 'react-router-dom';
import {
  ClipboardCheck,
  FileBarChart2,
  History,
  LayoutDashboard,
  Radar,
  ScanSearch,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import Badge from '../common/Badge.jsx';
import {
  getRoleBadgeTone,
  getRoleLabel,
  getStoredUser,
} from '../../utils/statusStyles.js';

export default function Sidebar({ mobileOpen, onClose }) {
  const [storedUser, setStoredUser] = useState(() => getStoredUser());

  useEffect(() => {
    const sync = () => setStoredUser(getStoredUser());
    window.addEventListener('mailsentinel-auth-changed', sync);
    window.addEventListener('storage', sync);
    return () => {
      window.removeEventListener('mailsentinel-auth-changed', sync);
      window.removeEventListener('storage', sync);
    };
  }, []);

  const role = storedUser?.role || 'user';
  const isOfficer = role === 'analyst' || role === 'authority';
  const isAuthority = role === 'authority';

  const navItems = [
    { to: '/', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/scanner', label: 'Email Scanner', icon: ScanSearch },
    { to: '/threat-analysis', label: 'Threat Analysis', icon: ShieldAlert },
    { to: '/history', label: 'Investigation History', icon: History },
    ...(isOfficer ? [{ to: '/officer', label: 'Officer Queue', icon: Shield }] : []),
    ...(isAuthority ? [{ to: '/authority', label: 'Authority Panel', icon: ClipboardCheck }] : []),
    ...(isOfficer ? [{ to: '/intelligence', label: 'Threat Intelligence', icon: Radar }] : []),
    { to: '/reports', label: 'Reports', icon: FileBarChart2 },
    { to: '/settings', label: 'Settings', icon: Settings },
  ];

  const label = storedUser?.email ? storedUser.email.split('@')[0] : 'Not Signed In';
  const sublabel = storedUser?.email || 'Sign in on History';
  const initials = storedUser?.email ? storedUser.email.slice(0, 2).toUpperCase() : '?';

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm lg:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-68 flex-col border-r border-sentinel-border bg-sentinel-navy transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex items-center justify-between border-b border-sentinel-border px-5 py-4">
          <NavLink
            to="/"
            onClick={onClose}
            className="flex items-center gap-3 focus:outline-none"
          >
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600 to-purple-600 text-white shadow-lg shadow-purple-900/40">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <span className="block text-base font-bold tracking-tight text-white">
                MailSentinel
              </span>
              <span className="block text-[11px] font-medium text-purple-300/90">
                AI Threat Forensics
              </span>
            </div>
          </NavLink>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close navigation"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white lg:hidden"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
          <p className="px-3 pb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Security Operations
          </p>
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/'}
                onClick={onClose}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-all ${
                    isActive
                      ? 'bg-gradient-to-r from-blue-600/20 to-purple-600/20 text-white ring-1 ring-purple-500/40'
                      : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0 text-blue-400" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-sentinel-border p-4">
          <div className="rounded-xl border border-sentinel-border bg-sentinel-bg/70 p-3">
            <div className="flex items-center justify-between gap-3">
              <NavLink to="/history" onClick={onClose} className="flex min-w-0 items-center gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-blue-500 to-purple-600 text-xs font-bold text-white">
                  {initials}
                </div>
                <div className="min-w-0">
                  <p className="truncate text-xs font-semibold text-white">{label}</p>
                  <p className="truncate text-[11px] text-slate-400">{sublabel}</p>
                </div>
              </NavLink>
              <NavLink
                to="/settings"
                onClick={onClose}
                title="Open Settings"
                className="rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-slate-800 hover:text-purple-300"
              >
                <Settings className="h-4 w-4" />
              </NavLink>
            </div>
            {storedUser && (
              <div className="mt-2.5 border-t border-sentinel-border/60 pt-2">
                <Badge tone={getRoleBadgeTone(role)}>{getRoleLabel(role)}</Badge>
              </div>
            )}
          </div>
        </div>
      </aside>
    </>
  );
}
