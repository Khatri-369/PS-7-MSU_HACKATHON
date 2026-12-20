import { useState } from 'react';
import { Check, Shield } from 'lucide-react';
import AuthSessionCard from '../components/common/AuthSessionCard.jsx';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import PageHeader from '../components/common/PageHeader.jsx';

export default function SettingsPage() {
  const [maskPii, setMaskPii] = useState(true);
  const [autoQuarantine, setAutoQuarantine] = useState(true);
  const [retentionDays, setRetentionDays] = useState('90');
  const [saved, setSaved] = useState(false);

  function handleSave(e) {
    e.preventDefault();
    setSaved(true);
    setTimeout(() => setSaved(false), 2500);
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Platform Settings"
        subtitle="Manage your analyst account session, privacy masking, and retention preferences."
        badgeText="Account & Settings"
      />

      <AuthSessionCard />

      <form onSubmit={handleSave} className="grid gap-6 lg:grid-cols-2">
        <Card
          title="Privacy & Compliance Safeguards"
          subtitle="Controls for sensitive email metadata and PII handling"
        >
          <div className="space-y-4 text-sm">
            <label className="flex items-center justify-between gap-4 rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3.5">
              <div>
                <p className="font-medium text-slate-100">
                  Mask Sensitive PII in Reports
                </p>
                <p className="text-xs text-slate-400">
                  Redact personal recipient addresses in exported summaries.
                </p>
              </div>
              <input
                type="checkbox"
                checked={maskPii}
                onChange={(e) => setMaskPii(e.target.checked)}
                className="h-4 w-4 accent-purple-500"
              />
            </label>

            <label className="flex items-center justify-between gap-4 rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3.5">
              <div>
                <p className="font-medium text-slate-100">
                  High-Risk Alert Threshold
                </p>
                <p className="text-xs text-slate-400">
                  Flag emails scoring 80+ for immediate SOC review.
                </p>
              </div>
              <input
                type="checkbox"
                checked={autoQuarantine}
                onChange={(e) => setAutoQuarantine(e.target.checked)}
                className="h-4 w-4 accent-purple-500"
              />
            </label>

            <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3.5">
              <label className="block text-xs font-medium text-slate-300">
                Evidence Retention Window (Days)
              </label>
              <select
                value={retentionDays}
                onChange={(e) => setRetentionDays(e.target.value)}
                className="mt-2 w-full rounded-lg border border-sentinel-border bg-sentinel-navy px-3 py-2 text-sm text-slate-100 focus:border-purple-500 focus:outline-none"
              >
                <option value="30">30 Days</option>
                <option value="90">90 Days</option>
                <option value="180">180 Days</option>
                <option value="365">365 Days</option>
              </select>
            </div>
          </div>
        </Card>

        <Card
          title="Environment & API Security"
          subtitle="API keys are managed via backend/.env and never exposed in client code"
        >
          <div className="space-y-4 text-xs">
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
              Supabase credentials and AI API keys remain server-side in{' '}
              <code className="text-purple-300">backend/.env</code>.
            </div>

            <div className="flex items-center justify-end gap-3 pt-2">
              {saved && (
                <span className="inline-flex items-center gap-1.5 text-xs text-emerald-400">
                  <Check className="h-4 w-4" />
                  Preferences updated
                </span>
              )}
              <Button type="submit">Save Preferences</Button>
            </div>
          </div>
        </Card>
      </form>
    </div>
  );
}
