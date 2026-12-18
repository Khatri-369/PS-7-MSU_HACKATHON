import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search } from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import SampleDataBanner from '../components/common/SampleDataBanner.jsx';
import { SAMPLE_INVESTIGATIONS } from '../data/sampleForensicData.js';

export default function InvestigationHistoryPage() {
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState('All');

  const filtered = useMemo(() => {
    return SAMPLE_INVESTIGATIONS.filter((item) => {
      const matchesVerdict =
        verdictFilter === 'All' || item.verdict === verdictFilter;
      const q = query.trim().toLowerCase();
      const matchesQuery =
        !q ||
        item.id.toLowerCase().includes(q) ||
        item.subject.toLowerCase().includes(q) ||
        item.sender.toLowerCase().includes(q) ||
        item.originIp.toLowerCase().includes(q);
      return matchesVerdict && matchesQuery;
    });
  }, [query, verdictFilter]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Investigation History"
        subtitle="Searchable archive of email forensic cases and campaign clusters."
        badgeText="Sample Archive"
      />

      <SampleDataBanner />

      <Card>
        <div className="mb-5 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="relative flex-1 max-w-md">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search by Case ID, subject, sender, or IP..."
              className="w-full rounded-lg border border-sentinel-border bg-sentinel-bg py-2 pl-9 pr-3 text-sm text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap gap-2">
            {['All', 'Phishing', 'Suspicious', 'Safe'].map((filter) => (
              <Button
                key={filter}
                size="sm"
                variant={verdictFilter === filter ? 'primary' : 'secondary'}
                onClick={() => setVerdictFilter(filter)}
              >
                {filter}
              </Button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[700px] text-left text-sm">
            <thead>
              <tr className="border-b border-sentinel-border text-xs uppercase tracking-wider text-slate-400">
                <th className="pb-3 font-medium">Case ID</th>
                <th className="pb-3 font-medium">Subject</th>
                <th className="pb-3 font-medium">Sender</th>
                <th className="pb-3 font-medium">Verdict</th>
                <th className="pb-3 font-medium">Timestamp</th>
                <th className="pb-3 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-sentinel-border/60">
              {filtered.map((item) => (
                <tr
                  key={item.id}
                  className="transition-colors hover:bg-sentinel-surfaceHover/60"
                >
                  <td className="py-3.5 font-mono text-xs text-blue-300">
                    {item.id}
                  </td>
                  <td className="py-3.5 pr-4 font-medium text-slate-100">
                    {item.subject}
                  </td>
                  <td className="py-3.5 font-mono text-xs text-slate-400">
                    {item.sender}
                  </td>
                  <td className="py-3.5">
                    <Badge
                      tone={
                        item.verdict === 'Phishing'
                          ? 'danger'
                          : item.verdict === 'Suspicious'
                          ? 'warning'
                          : 'success'
                      }
                    >
                      {item.verdict}
                    </Badge>
                  </td>
                  <td className="py-3.5 text-xs text-slate-400">
                    {item.timestamp}
                  </td>
                  <td className="py-3.5 text-right">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => navigate(`/threat-analysis?id=${item.id}`)}
                    >
                      Open Case
                    </Button>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td
                    colSpan={6}
                    className="py-8 text-center text-sm text-slate-400"
                  >
                    No sample investigations match your filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
