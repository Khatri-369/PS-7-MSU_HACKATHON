import { useEffect, useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  ClipboardCheck,
  FileBarChart2,
  FlaskConical,
  GitBranch,
  History,
  LayoutDashboard,
  LogIn,
  LogOut,
  Radar,
  ScanSearch,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import AuthModal from '../common/AuthModal.jsx';
import Badge from '../common/Badge.jsx';
import {
  getRoleBadgeTone,
  getRoleLabel,
  getStoredUser,
} from '../../utils/statusStyles.js';

export default function Sidebar({ mobileOpen, onClose }) {
  const navigate = useNavigate();
  const [storedUser, setStoredUser] = useState(() => getStoredUser());
  const [authModalOpen, setAuthModalOpen] = useState(false);

  useEffect(() => {
    const sync = () => setStoredUser(getStoredUser());
    const openAuth = () => setAuthModalOpen(true);
    window.addEventListener('mailsentinel-auth-changed', sync);
    window.addEventListener('mailsentinel-open-auth', openAuth);
    window.addEventListener('storage', sync);
    return () => {
      window.removeEventListener('mailsentinel-auth-changed', sync);
      window.removeEventListener('mailsentinel-open-auth', openAuth);
      window.removeEventListener('storage', sync);
    };
  }, []);

  function handleSignOut() {
    localStorage.removeItem('mailsentinel_auth_token');
    localStorage.removeItem('mailsentinel_auth_user');
    setStoredUser(null);
    window.dispatchEvent(new Event('mailsentinel-auth-changed'));
    onClose?.();
    navigate('/login', { replace: true });
  }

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
    { to: '/campaigns', label: 'Campaigns', icon: GitBranch },
    ...(isOfficer ? [{ to: '/evaluation', label: 'Evaluation', icon: FlaskConical }] : []),
    { to: '/reports', label: 'Reports', icon: FileBarChart2 },
    { to: '/settings', label: 'Settings', icon: Settings },
  ];

  const label = storedUser?.email ? storedUser.email.split('@')[0] : 'Guest';
  const sublabel = storedUser?.email || 'Not signed in';
  const initials = storedUser?.email ? storedUser.email.slice(0, 2).toUpperCase() : 'G';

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
        className={`fixed inset-y-0 left-0 z-40 flex h-screen w-72 shrink-0 flex-col border-r border-sentinel-border bg-sentinel-navy transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex items-center justify-between border-b border-sentinel-border px-5 py-4">
          <NavLink
            to="/"
            onClick={onClose}
            className="flex items-center gap-3 focus:outline-none"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-blue-600/90 text-white shadow-sm">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <span className="block text-base font-bold tracking-tight text-white">
                MailSentinel
              </span>
              <span className="block text-[11px] font-medium text-slate-400">
                Email Security Platform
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
          {storedUser ? (
            <div className="rounded-xl border border-sentinel-border bg-sentinel-bg/70 p-3">
              <div className="flex items-center justify-between gap-2.5">
                <div className="flex min-w-0 items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-blue-600 text-xs font-bold text-white">
                    {initials}
                  </div>
                  <div className="min-w-0">
                    <p className="truncate text-xs font-semibold text-white">{label}</p>
                    <p className="truncate text-[11px] text-slate-400">{sublabel}</p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleSignOut}
                  title="Sign out"
                  aria-label="Sign out"
                  className="rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-slate-800 hover:text-red-400"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              </div>
              <div className="mt-2.5 flex items-center justify-between border-t border-sentinel-border/60 pt-2">
                <Badge tone={getRoleBadgeTone(role)}>{getRoleLabel(role)}</Badge>
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="text-[11px] font-medium text-slate-400 transition-colors hover:text-red-400"
                >
                  Sign Out
                </button>
              </div>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setAuthModalOpen(true)}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white shadow-sm transition-colors hover:bg-blue-500"
            >
              <LogIn className="h-4 w-4" />
              Sign In
            </button>
          )}
        </div>
      </aside>
      <AuthModal open={authModalOpen} onClose={() => setAuthModalOpen(false)} />
    </>
  );
}
