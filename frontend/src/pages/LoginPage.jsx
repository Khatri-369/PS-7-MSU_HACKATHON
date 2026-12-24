import { useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import Button from '../components/common/Button.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import { loginAccount, registerAccount } from '../services/emailApi.js';
import { getRoleLabel } from '../utils/statusStyles.js';

function notifyAuthChanged() {
  window.dispatchEvent(new Event('mailsentinel-auth-changed'));
}

export default function LoginPage() {
  const navigate = useNavigate();
  const [tab, setTab] = useState('login');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  function redirectForRole(user) {
    if (!user) return;
    if (user.role === 'authority') {
      navigate('/authority', { replace: true });
    } else if (user.role === 'analyst') {
      navigate('/officer', { replace: true });
    } else {
      navigate('/scanner', { replace: true });
    }
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const data =
        tab === 'register'
          ? await registerAccount({ email, password, fullName })
          : await loginAccount({ email, password });

      if (data.accessToken) {
        localStorage.setItem('mailsentinel_auth_token', data.accessToken);
        localStorage.setItem('mailsentinel_auth_user', JSON.stringify(data.user));
        setPassword('');
        setNotice(
          tab === 'register'
            ? `Account created — signed in as ${getRoleLabel(data.user?.role)}.`
            : `Signed in as ${data.user?.email}.`
        );
        notifyAuthChanged();
        redirectForRole(data.user);
      } else {
        setNotice(data.message || 'Check your email to confirm your account before signing in.');
      }
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[#f8fafc] px-4 py-12 text-slate-900">
      <div className="w-full max-w-md space-y-6">
        <div className="flex flex-col items-center text-center">
          <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl bg-blue-600 text-white shadow-sm">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            MailSentinel
          </h1>
          <p className="mt-1 text-sm text-slate-500">
            Email Security &amp; Forensic Intelligence Platform
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
          <div className="grid grid-cols-2 rounded-lg bg-slate-100 p-1 text-xs font-medium">
            <button
              type="button"
              onClick={() => {
                setTab('login');
                setError('');
                setNotice('');
              }}
              className={`rounded-md py-2 transition-colors ${
                tab === 'login'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-500 hover:text-slate-700'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setTab('register');
                setError('');
                setNotice('');
              }}
              className={`rounded-md py-2 transition-colors ${
                tab === 'register'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-500 hover:text-slate-700'
              }`}
            >
              Create Account
            </button>
          </div>

          {error && (
            <div className="mt-4">
              <ErrorAlert title="Authentication" message={error} onDismiss={() => setError('')} />
            </div>
          )}

          {notice && (
            <p className="mt-4 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800">
              {notice}
            </p>
          )}

          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            {tab === 'register' && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  Full name
                </label>
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Your name"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                />
              </div>
            )}

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700">
                Email address
              </label>
              <input
                type="email"
                required
                autoFocus
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
                className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700">
                Password
              </label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
              />
            </div>

            <Button type="submit" disabled={busy} className="w-full py-2.5">
              {busy
                ? 'Please wait...'
                : tab === 'login'
                  ? 'Sign In'
                  : 'Create Account'}
            </Button>
          </form>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
          <p className="mb-2.5 text-center text-xs font-medium text-slate-500">
            Demo accounts (click to auto-fill email &amp; password)
          </p>
          <div className="grid gap-2 sm:grid-cols-3">
            {[
              { role: 'User / Reporter', name: 'Deep', email: 'deep@mailsentinel.demo', accent: 'text-blue-700' },
              { role: 'Cyber Officer', name: 'Dharmim', email: 'dharmim@mailsentinel.demo', accent: 'text-purple-700' },
              { role: 'Authority', name: 'Om', email: 'om@mailsentinel.demo', accent: 'text-emerald-700' },
            ].map((acct) => (
              <button
                key={acct.email}
                type="button"
                onClick={() => {
                  setTab('login');
                  setEmail(acct.email);
                  setPassword('MailSentinel@2026');
                  setError('');
                  setNotice(`Selected ${acct.name} (${acct.role}). Click Sign In to continue.`);
                }}
                className="rounded-xl border border-slate-200 bg-slate-50 p-2.5 text-left transition-colors hover:border-blue-400 hover:bg-blue-50 focus:outline-none focus:ring-2 focus:ring-blue-500/30"
              >
                <p className={`text-xs font-semibold ${acct.accent}`}>{acct.name}</p>
                <p className="text-[11px] text-slate-500">{acct.role}</p>
              </button>
            ))}
          </div>
        </div>

        <p className="text-center text-xs text-slate-400">
          Need to go back?{' '}
          <button
            type="button"
            onClick={() => navigate('/')}
            className="font-medium text-blue-600 hover:underline"
          >
            Continue to Dashboard
          </button>
        </p>
      </div>
    </div>
  );
}
