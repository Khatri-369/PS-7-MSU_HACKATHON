import { useMemo, useState } from 'react';
import { Globe, Radar, Search } from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Card from '../components/common/Card.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import SampleDataBanner from '../components/common/SampleDataBanner.jsx';
import { SAMPLE_THREAT_INTEL } from '../data/sampleForensicData.js';

export default function ThreatIntelligencePage() {
  const [search, setSearch] = useState('');

  const indicators = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return SAMPLE_THREAT_INTEL;
    return SAMPLE_THREAT_INTEL.filter(
      (item) =>
        item.indicator.toLowerCase().includes(q) ||
        item.threatType.toLowerCase().includes(q) ||
        item.origin.toLowerCase().includes(q)
    );
  }, [search]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Intelligence"
        subtitle="Correlated malicious domains, relay IPs, and campaign infrastructure indicators."
        badgeText="Sample IOC Feed"
      />

      <SampleDataBanner />

      <Card
        title="Indicator of Compromise (IOC) Watchlist"
        subtitle="Sample correlated domains and IP addresses"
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
        <div className="overflow-x-auto">
          <table className="w-full min-w-[680px] text-left text-sm">
            <thead>
              <tr className="border-b border-sentinel-border text-xs uppercase tracking-wider text-slate-400">
                <th className="pb-3 font-medium">Indicator</th>
                <th className="pb-3 font-medium">Type</th>
                <th className="pb-3 font-medium">Threat Classification</th>
                <th className="pb-3 font-medium">Origin</th>
                <th className="pb-3 font-medium">Confidence</th>
                <th className="pb-3 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-sentinel-border/60">
              {indicators.map((ioc) => (
                <tr
                  key={ioc.id}
                  className="transition-colors hover:bg-sentinel-surfaceHover/60"
                >
                  <td className="py-3.5 font-mono text-xs text-purple-300">
                    <span className="inline-flex items-center gap-2">
                      <Radar className="h-3.5 w-3.5 text-blue-400" />
                      {ioc.indicator}
                    </span>
                  </td>
                  <td className="py-3.5 text-xs text-slate-300">{ioc.type}</td>
                  <td className="py-3.5 text-xs text-slate-200">
                    {ioc.threatType}
                  </td>
                  <td className="py-3.5 text-xs text-slate-400">
                    <span className="inline-flex items-center gap-1.5">
                      <Globe className="h-3.5 w-3.5 text-slate-500" />
                      {ioc.origin}
                    </span>
                  </td>
                  <td className="py-3.5 text-xs font-semibold text-blue-300">
                    {ioc.confidence}
                  </td>
                  <td className="py-3.5">
                    <Badge
                      tone={ioc.status === 'Blocked' ? 'danger' : 'warning'}
                    >
                      {ioc.status}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
