import { useEffect, useState } from 'react';
import { KeyRound, LogOut } from 'lucide-react';
import Badge from './Badge.jsx';
import Button from './Button.jsx';
import Card from './Card.jsx';
import ErrorAlert from './ErrorAlert.jsx';
import {
  fetchCurrentUser,
  loginAccount,
  registerAccount,
} from '../../services/emailApi.js';
import {
  getRoleBadgeTone,
  getRoleLabel,
  getStoredUser,
} from '../../utils/statusStyles.js';

function notifyAuthChanged() {
  window.dispatchEvent(new Event('mailsentinel-auth-changed'));
}

export default function AuthSessionCard({ onAuthChange }) {
  const [tokenInput, setTokenInput] = useState(
    () => localStorage.getItem('mailsentinel_auth_token') || ''
  );
  const [authTab, setAuthTab] = useState('login');
  const [authEmail, setAuthEmail] = useState('');
  const [authPassword, setAuthPassword] = useState('');
  const [authFullName, setAuthFullName] = useState('');
  const [authBusy, setAuthBusy] = useState(false);
  const [authNotice, setAuthNotice] = useState('');
  const [authError, setAuthError] = useState('');
  const [currentUser, setCurrentUser] = useState(() => getStoredUser());

  useEffect(() => {
    const token = localStorage.getItem('mailsentinel_auth_token');
    if (!token) return;
    fetchCurrentUser()
      .then((res) => {
        setCurrentUser(res.user);
        localStorage.setItem('mailsentinel_auth_user', JSON.stringify(res.user));
        notifyAuthChanged();
      })
      .catch(() => {});
  }, []);

  function handleApplyToken(e) {
    e.preventDefault();
    const cleaned = tokenInput.trim();
    localStorage.setItem('mailsentinel_auth_token', cleaned);
    setAuthError('');
    setAuthNotice('JWT applied.');
    notifyAuthChanged();
    if (cleaned) {
      fetchCurrentUser()
        .then((res) => {
          setCurrentUser(res.user);
          localStorage.setItem('mailsentinel_auth_user', JSON.stringify(res.user));
          notifyAuthChanged();
          onAuthChange?.(res.user);
        })
        .catch(() => {
          setCurrentUser(null);
          notifyAuthChanged();
          onAuthChange?.(null);
        });
    } else {
      setCurrentUser(null);
      localStorage.removeItem('mailsentinel_auth_user');
      notifyAuthChanged();
      onAuthChange?.(null);
    }
  }

  async function handlePasswordAuth(e) {
    e.preventDefault();
    setAuthBusy(true);
    setAuthNotice('');
    setAuthError('');
    try {
      const data =
        authTab === 'register'
          ? await registerAccount({
              email: authEmail,
              password: authPassword,
              fullName: authFullName,
            })
          : await loginAccount({ email: authEmail, password: authPassword });

      if (data.accessToken) {
        localStorage.setItem('mailsentinel_auth_token', data.accessToken);
        localStorage.setItem('mailsentinel_auth_user', JSON.stringify(data.user));
        setTokenInput(data.accessToken);
        setCurrentUser(data.user);
        setAuthPassword('');
        setAuthNotice(
          authTab === 'register'
            ? `Account created and signed in as ${getRoleLabel(data.user?.role)}.`
            : `Signed in as ${data.user?.email} (${getRoleLabel(data.user?.role)}).`
        );
        notifyAuthChanged();
        onAuthChange?.(data.user);
      } else {
        setAuthNotice(
          data.message || 'Check your email to confirm your account before signing in.'
        );
      }
    } catch (err) {
      setAuthError(err.message || 'Authentication failed.');
    } finally {
      setAuthBusy(false);
    }
  }

  function handleSignOut() {
    localStorage.removeItem('mailsentinel_auth_token');
    localStorage.removeItem('mailsentinel_auth_user');
    setTokenInput('');
    setCurrentUser(null);
    setAuthError('');
    setAuthNotice('Signed out cleanly.');
    notifyAuthChanged();
    onAuthChange?.(null);
  }

  return (
    <Card
      title="Analyst Session Authentication"
      subtitle={
        currentUser
          ? `Signed in as ${currentUser.email} — all new .eml scans are persisted to Supabase PostgreSQL`
          : 'Sign in or create a Supabase account so uploaded .eml scans are persisted securely under your user ID'
      }
      action={
        currentUser ? (
          <Button size="sm" variant="secondary" onClick={handleSignOut}>
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </Button>
        ) : (
          <div className="flex gap-1.5">
            {['login', 'register', 'token'].map((tab) => (
              <Button
                key={tab}
                size="sm"
                variant={authTab === tab ? 'primary' : 'secondary'}
                onClick={() => setAuthTab(tab)}
              >
                {tab === 'login' ? 'Sign In' : tab === 'register' ? 'Create Account' : 'JWT Token'}
              </Button>
            ))}
          </div>
        )
      }
    >
      {authError && (
        <div className="mb-3">
          <ErrorAlert
            title="Authentication"
            message={authError}
            onDismiss={() => setAuthError('')}
          />
        </div>
      )}
      {authNotice && (
        <p className="mb-3 rounded-lg border border-emerald-500/30 bg-emerald-950/25 px-3 py-2 text-xs text-emerald-200">
          {authNotice}
        </p>
      )}

      {currentUser ? (
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-300">
          <div className="flex flex-wrap items-center gap-2">
            <span>
              User ID: <span className="font-mono text-blue-300">{currentUser.id}</span>
            </span>
            <Badge tone={getRoleBadgeTone(currentUser.role)}>
              Role: {getRoleLabel(currentUser.role)}
            </Badge>
          </div>
          <Badge tone="success">Supabase Persistence Active</Badge>
        </div>
      ) : authTab === 'token' ? (
        <form
          onSubmit={handleApplyToken}
          className="flex flex-col gap-3 sm:flex-row sm:items-center"
        >
          <div className="relative flex-1">
            <KeyRound className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="password"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder="Paste Supabase Access Token (JWT)..."
              className="w-full rounded-lg border border-sentinel-border bg-sentinel-bg py-2 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
            />
          </div>
          <Button type="submit" size="sm" variant="secondary">
            Apply Token
          </Button>
        </form>
      ) : (
        <form onSubmit={handlePasswordAuth} className="grid gap-3 sm:grid-cols-4">
          {authTab === 'register' && (
            <input
              type="text"
              value={authFullName}
              onChange={(e) => setAuthFullName(e.target.value)}
              placeholder="Full Name (optional)"
              className="rounded-lg border border-sentinel-border bg-sentinel-bg px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
            />
          )}
          <input
            type="email"
            required
            value={authEmail}
            onChange={(e) => setAuthEmail(e.target.value)}
            placeholder="analyst@example.com"
            className="rounded-lg border border-sentinel-border bg-sentinel-bg px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
          />
          <input
            type="password"
            required
            minLength={8}
            value={authPassword}
            onChange={(e) => setAuthPassword(e.target.value)}
            placeholder="Password (min 8 chars)"
            className="rounded-lg border border-sentinel-border bg-sentinel-bg px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
          />
          <Button type="submit" size="sm" disabled={authBusy}>
            {authBusy
              ? 'Please wait...'
              : authTab === 'register'
                ? 'Create Account'
                : 'Sign In'}
          </Button>
        </form>
      )}
    </Card>
  );
}
