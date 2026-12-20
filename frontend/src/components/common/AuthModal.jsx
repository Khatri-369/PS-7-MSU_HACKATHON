import { useState } from 'react';
import { ShieldCheck, X } from 'lucide-react';
import Button from './Button.jsx';
import ErrorAlert from './ErrorAlert.jsx';
import {
  loginAccount,
  registerAccount,
} from '../../services/emailApi.js';
import { getRoleLabel } from '../../utils/statusStyles.js';

function notifyAuthChanged() {
  window.dispatchEvent(new Event('mailsentinel-auth-changed'));
}

export default function AuthModal({ open, onClose }) {
  const [tab, setTab] = useState('login');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  if (!open) return null;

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
            ? `Welcome! Signed in as ${getRoleLabel(data.user?.role)}.`
            : `Signed in as ${data.user?.email}.`
        );
        notifyAuthChanged();
        setTimeout(() => {
          setNotice('');
          onClose?.();
        }, 350);
      } else {
        setNotice(data.message || 'Please check your email to confirm your account.');
      }
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="Sign in to MailSentinel"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 text-slate-900 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-600 text-white">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-lg font-bold text-slate-900">
                {tab === 'login' ? 'Sign in to MailSentinel' : 'Create your account'}
              </h2>
              <p className="text-xs text-slate-500">
                {tab === 'login'
                  ? 'Access your saved scans and workflows.'
                  : 'Save scan history and report suspicious emails.'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close sign in dialog"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="mt-5 grid grid-cols-2 rounded-lg bg-slate-100 p-1 text-xs font-medium">
          <button
            type="button"
            onClick={() => {
              setTab('login');
              setError('');
              setNotice('');
            }}
            className={`rounded-md py-2 transition-colors ${
              tab === 'login' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-700'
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
              tab === 'register' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-700'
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

        <form onSubmit={handleSubmit} className="mt-4 space-y-3.5">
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
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm text-slate-900 placeholder-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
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
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm text-slate-900 placeholder-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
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
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm text-slate-900 placeholder-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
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
    </div>
  );
}
