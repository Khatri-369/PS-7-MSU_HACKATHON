import { useCallback, useEffect, useState } from 'react';
import { Check, Shield, Trash2 } from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import {
  fetchPrivacyPolicy,
  fetchPrivacySettings,
  previewExpiredRecords,
  purgeExpiredRecords,
  savePrivacySettings,
} from '../services/emailApi.js';
import { hasAuthToken } from '../utils/investigationData.js';

export default function SettingsPage() {
  const [retentionDays, setRetentionDays] = useState(90);
  const [maskEmailPreviews, setMaskEmailPreviews] = useState(true);
  const [storeBodyPreview, setStoreBodyPreview] = useState(true);
  const [policyRows, setPolicyRows] = useState([]);
  const [lastPurgeInfo, setLastPurgeInfo] = useState(null);
  const [migrationRequired, setMigrationRequired] = useState(false);
  const [expiredPreview, setExpiredPreview] = useState(null);
  const [saving, setSaving] = useState(false);
  const [purging, setPurging] = useState(false);
  const [savedMsg, setSavedMsg] = useState('');
  const [error, setError] = useState('');

  const authed = hasAuthToken();

  const loadSettings = useCallback(async () => {
    setError('');
    try {
      const pol = await fetchPrivacyPolicy();
      setPolicyRows(pol?.policy || []);
    } catch {
      // Ignore policy fetch failure silently
    }

    if (!hasAuthToken()) return;

    try {
      const res = await fetchPrivacySettings();
      setRetentionDays(Number(res.retentionDays) || 90);
      setMaskEmailPreviews(Boolean(res.maskEmailPreviews));
      setStoreBodyPreview(Boolean(res.storeBodyPreview));
      setMigrationRequired(Boolean(res.migrationRequired));
      if (res.lastPurgeAt) {
        setLastPurgeInfo({ at: res.lastPurgeAt, count: res.lastPurgeCount ?? 0 });
      }
      if (Array.isArray(res.policy)) setPolicyRows(res.policy);
    } catch (err) {
      setError(err.message || 'Unable to load privacy settings from backend.');
    }
  }, []);

  useEffect(() => {
    loadSettings();
    window.addEventListener('mailsentinel-auth-changed', loadSettings);
    return () => window.removeEventListener('mailsentinel-auth-changed', loadSettings);
  }, [loadSettings]);

  async function handleSave(e) {
    e.preventDefault();
    if (!hasAuthToken()) {
      setError('Sign in above to save retention preferences.');
      return;
    }
    setSaving(true);
    setError('');
    setSavedMsg('');
    try {
      const res = await savePrivacySettings({
        retentionDays: Number(retentionDays),
        maskEmailPreviews,
        storeBodyPreview,
      });
      setRetentionDays(Number(res.retentionDays));
      setMigrationRequired(false);
      setExpiredPreview(null);
      setSavedMsg('Preferences saved.');
      setTimeout(() => setSavedMsg(''), 3000);
    } catch (err) {
      setError(err.message || 'Failed to save privacy settings.');
    } finally {
      setSaving(false);
    }
  }

  async function handlePreviewExpired() {
    setError('');
    setSavedMsg('');
    try {
      const res = await previewExpiredRecords(Number(retentionDays));
      setExpiredPreview(res);
    } catch (err) {
      setError(err.message || 'Failed to preview expired investigations.');
    }
  }

  async function handlePurgeExpired() {
    setPurging(true);
    setError('');
    setSavedMsg('');
    try {
      const res = await purgeExpiredRecords(Number(retentionDays));
      setExpiredPreview({ ...res, expiredCount: 0 });
      setLastPurgeInfo({ at: res.purgedAt, count: res.deletedCount });
      setSavedMsg(`Purged ${res.deletedCount} expired investigation(s) safely (cascade deleted).`);
    } catch (err) {
      setError(err.message || 'Failed to purge expired records.');
    } finally {
      setPurging(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings"
        subtitle="Manage your account session, privacy masking, and data retention preferences."
      />

      {error && (
        <ErrorAlert title="Settings Error" message={error} onDismiss={() => setError('')} />
      )}

      {migrationRequired && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-950/25 px-4 py-3 text-xs text-amber-200">
          Custom preference saving is temporarily unavailable in this environment. Expired record
          preview and cleanup remain active.
        </div>
      )}

      <form onSubmit={handleSave} className="grid gap-6 lg:grid-cols-2">
        <Card
          title="Privacy & Retention Controls"
          subtitle="Applied server-side with strict per-user privacy isolation"
        >
          <div className="space-y-4 text-sm">
            <label className="flex items-center justify-between gap-4 rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3.5">
              <div>
                <p className="font-medium text-slate-100">Mask Sensitive PII in Previews</p>
                <p className="text-xs text-slate-400">
                  Redact personal email local parts in shared views and Officer Queue.
                </p>
              </div>
              <input
                type="checkbox"
                checked={maskEmailPreviews}
                onChange={(e) => setMaskEmailPreviews(e.target.checked)}
                className="h-4 w-4 accent-purple-500"
              />
            </label>

            <label className="flex items-center justify-between gap-4 rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3.5">
              <div>
                <p className="font-medium text-slate-100">Store Truncated Body Preview</p>
                <p className="text-xs text-slate-400">
                  Keep only minimal preview text — raw .eml bodies and attachments are never stored permanently.
                </p>
              </div>
              <input
                type="checkbox"
                checked={storeBodyPreview}
                onChange={(e) => setStoreBodyPreview(e.target.checked)}
                className="h-4 w-4 accent-purple-500"
              />
            </label>

            <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3.5">
              <label className="block text-xs font-medium text-slate-300">
                Investigation Retention Window (Days)
              </label>
              <select
                value={retentionDays}
                onChange={(e) => {
                  setRetentionDays(Number(e.target.value));
                  setExpiredPreview(null);
                }}
                className="mt-2 w-full rounded-lg border border-sentinel-border bg-sentinel-navy px-3 py-2 text-sm text-slate-100 focus:border-purple-500 focus:outline-none"
              >
                <option value={30}>30 Days</option>
                <option value={90}>90 Days</option>
                <option value={180}>180 Days</option>
                <option value={365}>365 Days</option>
              </select>
            </div>

            <div className="flex flex-wrap items-center justify-end gap-3 pt-1">
              {savedMsg && (
                <span className="inline-flex items-center gap-1.5 text-xs text-emerald-400">
                  <Check className="h-4 w-4" />
                  {savedMsg}
                </span>
              )}
              <Button type="submit" disabled={saving || !authed}>
                {saving ? 'Saving...' : 'Save Preferences'}
              </Button>
            </div>
          </div>
        </Card>

        <Card
          title="Expired Record Cleanup & API Security"
          subtitle="Safely delete your own expired investigations (child rows cascade delete)"
        >
          <div className="space-y-4 text-xs">
            <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3.5">
              <p className="text-slate-300">
                Check how many of <strong>your</strong> investigations are older than{' '}
                <strong className="text-purple-300">{retentionDays} days</strong>. Other users&apos;
                investigations are never affected.
              </p>
              <div className="mt-3 flex flex-wrap gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  disabled={!authed}
                  onClick={handlePreviewExpired}
                >
                  Preview Expired Count
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  disabled={!authed || purging || !expiredPreview || expiredPreview.expiredCount === 0}
                  onClick={handlePurgeExpired}
                >
                  <Trash2 className="h-3.5 w-3.5 text-red-400" />
                  {purging ? 'Purging...' : 'Purge Expired Records'}
                </Button>
              </div>
              {expiredPreview && (
                <p className="mt-2.5 text-slate-300">
                  Expired before <span className="font-mono text-blue-300">{new Date(expiredPreview.cutoffIso).toUTCString()}</span>:{' '}
                  <strong className="text-white">{expiredPreview.expiredCount}</strong> investigation(s).
                </p>
              )}
              {lastPurgeInfo && (
                <p className="mt-1 text-[11px] text-slate-400">
                  Last purge: {new Date(lastPurgeInfo.at).toUTCString()} ({lastPurgeInfo.count} deleted)
                </p>
              )}
            </div>

            <div className="flex items-center justify-between rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3.5">
              <span className="flex items-center gap-2 text-slate-300">
                <Shield className="h-4 w-4 text-blue-400" />
                Backend API Endpoint
              </span>
              <Badge tone="info">
                {import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000/api'}
              </Badge>
            </div>

            <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3.5 text-slate-400">
              All credentials, AI keys, and threat intelligence tokens are isolated server-side and
              never exposed to your browser.
            </div>
          </div>
        </Card>
      </form>

      {policyRows.length > 0 && (
        <Card
          title="Data Retention Schedule"
          subtitle="Exactly what MailSentinel retains and for how long"
        >
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-xs">
              <thead className="border-b border-sentinel-border text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">Data Type</th>
                  <th className="px-3 py-2.5">Retention Duration</th>
                  <th className="px-3 py-2.5">Storage Location</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-sentinel-border/60">
                {policyRows.map((row) => (
                  <tr key={row.dataType}>
                    <td className="px-3 py-2.5 font-medium text-slate-100">{row.dataType}</td>
                    <td className="px-3 py-2.5 text-purple-300">{row.retained}</td>
                    <td className="px-3 py-2.5 text-slate-400">{row.storage}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
