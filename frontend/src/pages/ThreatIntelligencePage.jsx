import { useCallback, useEffect, useState } from 'react';
import { Globe, Radar, RefreshCw, Search } from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import LoadingSpinner from '../components/common/LoadingSpinner.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import { fetchThreatIntelIocs } from '../services/emailApi.js';
import { buildIocsFromSession, hasAuthToken } from '../utils/investigationData.js';
import { getSavedScans } from '../utils/scanSession.js';

function getStatusTone(status) {
  if (status === 'Malicious' || status === 'High Risk') return 'danger';
  if (status === 'Suspicious') return 'warning';
  if (status === 'Not Listed') return 'success';
  return 'neutral';
}

export default function ThreatIntelligencePage() {
  const [search, setSearch] = useState('');
  const [data, setData] = useState({ source: 'session', total: 0, items: [] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadIocs = useCallback(async () => {
    setLoading(true);
    setError('');
    if (hasAuthToken()) {
      try {
        const res = await fetchThreatIntelIocs({ search, limit: 150 });
        setData(res);
      } catch (err) {
        setError(err.message || 'Failed to load threat intelligence indicators.');
        setData(buildIocsFromSession(getSavedScans(), search));
      } finally {
        setLoading(false);
      }
      return;
    }

    setData(buildIocsFromSession(getSavedScans(), search));
    setLoading(false);
  }, [search]);

  useEffect(() => {
    loadIocs();
  }, [loadIocs]);

  const isPersisted = data.source === 'supabase';

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Intelligence"
        subtitle="Real indicators (URLs, domains, sender domains, relay IPs) extracted from your scanned emails."
        badgeText={isPersisted ? 'Supabase Live IOCs' : 'Session Real IOCs'}
        actions={
          <Button variant="secondary" onClick={loadIocs} disabled={loading}>
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        }
      />

      {error && (
        <ErrorAlert title="Threat Intelligence" message={error} onDismiss={() => setError('')} />
      )}

      <Card
        title="Indicator of Compromise (IOC) Watchlist"
        subtitle={
          isPersisted
            ? `${data.total} real indicator(s) aggregated from your Supabase investigations`
            : `${data.total} real indicator(s) extracted from current browser session scans`
        }
        action={
          <div className="relative w-64">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter IOCs..."
              className="w-full rounded-lg border border-sentinel-border bg-sentinel-bg py-1.5 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
            />
          </div>
        }
      >
        {loading ? (
          <div className="py-10">
            <LoadingSpinner label="Aggregating observed IOCs..." />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[740px] text-left text-sm">
              <thead>
                <tr className="border-b border-sentinel-border text-xs uppercase tracking-wider text-slate-400">
                  <th className="pb-3 font-medium">Indicator</th>
                  <th className="pb-3 font-medium">Type</th>
                  <th className="pb-3 font-medium">Observed Context</th>
                  <th className="pb-3 font-medium">Source</th>
                  <th className="pb-3 font-medium">Scans</th>
                  <th className="pb-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-sentinel-border/60">
                {data.items.map((ioc) => (
                  <tr
                    key={ioc.id}
                    className="transition-colors hover:bg-sentinel-surfaceHover/60"
                  >
                    <td className="max-w-xs py-3.5 pr-3 font-mono text-xs text-purple-300">
                      <span className="inline-flex items-start gap-2 break-all">
                        <Radar className="mt-0.5 h-3.5 w-3.5 shrink-0 text-blue-400" />
                        {ioc.indicator}
                      </span>
                    </td>
                    <td className="py-3.5 text-xs text-slate-300">{ioc.type}</td>
                    <td className="py-3.5 pr-3 text-xs text-slate-200">{ioc.threatType}</td>
                    <td className="py-3.5 text-xs text-slate-400">
                      <span className="inline-flex items-center gap-1.5">
                        <Globe className="h-3.5 w-3.5 text-slate-500" />
                        {ioc.source}
                      </span>
                    </td>
                    <td className="py-3.5 text-xs font-semibold text-blue-300">
                      {ioc.occurrences}
                    </td>
                    <td className="py-3.5">
                      <Badge tone={getStatusTone(ioc.status)}>{ioc.status}</Badge>
                    </td>
                  </tr>
                ))}
                {data.items.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-10 text-center text-xs text-slate-400">
                      No real IOCs observed yet. All mock threat-intel data has been removed; scan
                      an .eml file to extract real indicators.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
