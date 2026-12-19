import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ChevronLeft, ChevronRight, KeyRound, LogOut, Search } from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import LoadingSpinner from '../components/common/LoadingSpinner.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import {
  fetchCurrentUser,
  fetchInvestigationHistory,
  loginAccount,
  registerAccount,
} from '../services/emailApi.js';

const CLASSIFICATIONS = [
  'ALL',
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'PHISHING',
  'SUSPICIOUS',
  'SAFE',
];

function getRiskTone(category) {
  if (category === 'CRITICAL' || category === 'HIGH') return 'danger';
  if (category === 'MEDIUM') return 'warning';
  return 'success';
}

export default function InvestigationHistoryPage() {
  const navigate = useNavigate();
  const [items, setItems] = useState([]);
  const [pagination, setPagination] = useState({
    page: 1,
    limit: 10,
    total: 0,
    totalPages: 1,
  });

  const [search, setSearch] = useState('');
  const [classification, setClassification] = useState('ALL');
  const [minRiskScore, setMinRiskScore] = useState('');
  const [maxRiskScore, setMaxRiskScore] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [page, setPage] = useState(1);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [tokenInput, setTokenInput] = useState(
    () => localStorage.getItem('mailsentinel_auth_token') || ''
  );
  const [authTab, setAuthTab] = useState('login');
  const [authEmail, setAuthEmail] = useState('');
  const [authPassword, setAuthPassword] = useState('');
  const [authFullName, setAuthFullName] = useState('');
  const [authBusy, setAuthBusy] = useState(false);
  const [authNotice, setAuthNotice] = useState('');
  const [currentUser, setCurrentUser] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem('mailsentinel_auth_user') || 'null');
    } catch {
      return null;
    }
  });

  useEffect(() => {
    const token = localStorage.getItem('mailsentinel_auth_token');
    if (!token) return;
    fetchCurrentUser()
      .then((res) => {
        setCurrentUser(res.user);
        localStorage.setItem('mailsentinel_auth_user', JSON.stringify(res.user));
      })
      .catch(() => {});
  }, []);

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await fetchInvestigationHistory({
        page,
        limit: 10,
        search,
        classification,
        minRiskScore,
        maxRiskScore,
        dateFrom,
        dateTo,
      });
      setItems(data.items || []);
      setPagination(
        data.pagination || { page: 1, limit: 10, total: 0, totalPages: 1 }
      );
    } catch (err) {
      setError(err.message || 'Failed to load investigation history.');
      setItems([]);
    } finally {
      setLoading(false);
    }
  }, [
    page,
    search,
    classification,
    minRiskScore,
    maxRiskScore,
    dateFrom,
    dateTo,
  ]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  function handleApplyToken(e) {
    e.preventDefault();
    const cleaned = tokenInput.trim();
    localStorage.setItem('mailsentinel_auth_token', cleaned);
    setAuthNotice('JWT applied.');
    setPage(1);
    loadHistory();
    if (cleaned) {
      fetchCurrentUser()
        .then((res) => {
          setCurrentUser(res.user);
          localStorage.setItem('mailsentinel_auth_user', JSON.stringify(res.user));
        })
        .catch(() => setCurrentUser(null));
    }
  }

  async function handlePasswordAuth(e) {
    e.preventDefault();
    setAuthBusy(true);
    setAuthNotice('');
    setError('');
    try {
      const data =
        authTab === 'register'
          ? await registerAccount({ email: authEmail, password: authPassword, fullName: authFullName })
          : await loginAccount({ email: authEmail, password: authPassword });

      if (data.accessToken) {
        localStorage.setItem('mailsentinel_auth_token', data.accessToken);
        localStorage.setItem('mailsentinel_auth_user', JSON.stringify(data.user));
        setTokenInput(data.accessToken);
        setCurrentUser(data.user);
        setAuthPassword('');
        setAuthNotice(
          authTab === 'register'
            ? 'Account created and signed in. New scans will now save to Supabase!'
            : 'Signed in. New scans will now save to Supabase!'
        );
        setPage(1);
        loadHistory();
      } else {
        setAuthNotice(data.message || 'Check your email to confirm your account before signing in.');
      }
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setAuthBusy(false);
    }
  }

  function handleSignOut() {
    localStorage.removeItem('mailsentinel_auth_token');
    localStorage.removeItem('mailsentinel_auth_user');
    setTokenInput('');
    setCurrentUser(null);
    setItems([]);
    setAuthNotice('Signed out.');
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Investigation History"
        subtitle="PostgreSQL-backed archive of your email forensic scans with RLS isolation, search, and filtering."
        badgeText="Supabase PostgreSQL"
      />

      {error && (
        <ErrorAlert
          title="Investigation History Access"
          message={error}
          onDismiss={() => setError('')}
        />
      )}

      {/* Supabase Session Authentication */}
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
        {authNotice && (
          <p className="mb-3 rounded-lg border border-emerald-500/30 bg-emerald-950/25 px-3 py-2 text-xs text-emerald-200">
            {authNotice}
          </p>
        )}

        {currentUser ? (
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-300">
            <span>
              Authenticated User ID:{' '}
              <span className="font-mono text-blue-300">{currentUser.id}</span>
            </span>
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
              Apply Token &amp; Refresh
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

      {/* Filters & Results */}
      <Card>
        <div className="mb-5 grid gap-3 md:grid-cols-6">
          <div className="relative md:col-span-2">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search ID, subject, sender..."
              className="w-full rounded-lg border border-sentinel-border bg-sentinel-bg py-2 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
            />
          </div>

          <select
            value={classification}
            onChange={(e) => {
              setClassification(e.target.value);
              setPage(1);
            }}
            className="rounded-lg border border-sentinel-border bg-sentinel-bg px-3 py-2 text-xs text-slate-100 focus:border-purple-500 focus:outline-none"
          >
            {CLASSIFICATIONS.map((c) => (
              <option key={c} value={c}>
                Class: {c}
              </option>
            ))}
          </select>

          <div className="flex gap-2">
            <input
              type="number"
              min="0"
              max="100"
              value={minRiskScore}
              onChange={(e) => {
                setMinRiskScore(e.target.value);
                setPage(1);
              }}
              placeholder="Min Score"
              className="w-1/2 rounded-lg border border-sentinel-border bg-sentinel-bg px-2.5 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
            />
            <input
              type="number"
              min="0"
              max="100"
              value={maxRiskScore}
              onChange={(e) => {
                setMaxRiskScore(e.target.value);
                setPage(1);
              }}
              placeholder="Max Score"
              className="w-1/2 rounded-lg border border-sentinel-border bg-sentinel-bg px-2.5 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
            />
          </div>

          <input
            type="date"
            value={dateFrom}
            onChange={(e) => {
              setDateFrom(e.target.value);
              setPage(1);
            }}
            className="rounded-lg border border-sentinel-border bg-sentinel-bg px-2.5 py-2 text-xs text-slate-100 focus:border-purple-500 focus:outline-none"
          />

          <input
            type="date"
            value={dateTo}
            onChange={(e) => {
              setDateTo(e.target.value);
              setPage(1);
            }}
            className="rounded-lg border border-sentinel-border bg-sentinel-bg px-2.5 py-2 text-xs text-slate-100 focus:border-purple-500 focus:outline-none"
          />
        </div>

        {loading ? (
          <div className="py-10">
            <LoadingSpinner label="Querying Supabase investigation records..." />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[740px] text-left text-sm">
                <thead>
                  <tr className="border-b border-sentinel-border text-xs uppercase tracking-wider text-slate-400">
                    <th className="pb-3 font-medium">Investigation ID</th>
                    <th className="pb-3 font-medium">Subject &amp; Sender</th>
                    <th className="pb-3 font-medium">Risk</th>
                    <th className="pb-3 font-medium">AI</th>
                    <th className="pb-3 font-medium">Status</th>
                    <th className="pb-3 font-medium">Scanned At</th>
                    <th className="pb-3 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-sentinel-border/60">
                  {items.map((item) => (
                    <tr
                      key={item.id}
                      className="transition-colors hover:bg-sentinel-surfaceHover/60"
                    >
                      <td className="py-3.5 font-mono text-xs text-blue-300">
                        {item.investigation_id}
                      </td>
                      <td className="py-3.5 pr-4">
                        <p className="line-clamp-1 font-medium text-slate-100">
                          {item.subject}
                        </p>
                        <p className="mt-0.5 font-mono text-xs text-slate-400">
                          {item.sender || 'N/A'}
                        </p>
                      </td>
                      <td className="py-3.5">
                        <Badge tone={getRiskTone(item.risk_category)}>
                          {item.risk_category} ({item.risk_score})
                        </Badge>
                      </td>
                      <td className="py-3.5 text-xs text-slate-300">
                        {item.ai_classification || 'N/A'}
                      </td>
                      <td className="py-3.5 text-xs text-slate-300">
                        {item.investigation_status}
                      </td>
                      <td className="py-3.5 text-xs text-slate-400">
                        {item.scanned_at
                          ? new Date(item.scanned_at).toLocaleString()
                          : 'N/A'}
                      </td>
                      <td className="py-3.5 text-right">
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() =>
                            navigate(`/reports?case=${item.investigation_id}`)
                          }
                        >
                          Report
                        </Button>
                      </td>
                    </tr>
                  ))}
                  {items.length === 0 && (
                    <tr>
                      <td
                        colSpan={7}
                        className="py-10 text-center text-sm text-slate-400"
                      >
                        No database investigation records found.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            <div className="mt-4 flex items-center justify-between border-t border-sentinel-border pt-4 text-xs text-slate-400">
              <span>
                Page {pagination.page} of {pagination.totalPages} (
                {pagination.total} total)
              </span>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={pagination.page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  <ChevronLeft className="h-4 w-4" />
                  Prev
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={pagination.page >= pagination.totalPages}
                  onClick={() =>
                    setPage((p) => Math.min(pagination.totalPages, p + 1))
                  }
                >
                  Next
                  <ChevronRight className="h-4 w-4" />
                </Button>
              </div>
            </div>
          </>
        )}
      </Card>
    </div>
  );
}
