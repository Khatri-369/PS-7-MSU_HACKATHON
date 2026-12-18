import { useMemo } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Globe, Server, ShieldAlert } from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import SampleDataBanner from '../components/common/SampleDataBanner.jsx';
import { SAMPLE_INVESTIGATIONS } from '../data/sampleForensicData.js';

export default function ThreatAnalysisPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const selectedId = searchParams.get('id') || SAMPLE_INVESTIGATIONS[0].id;

  const investigation = useMemo(
    () =>
      SAMPLE_INVESTIGATIONS.find((item) => item.id === selectedId) ||
      SAMPLE_INVESTIGATIONS[0],
    [selectedId]
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Analysis"
        subtitle="Forensic breakdown of authentication headers, IOCs, relay chains, and origin geolocation."
        badgeText="Sample Case"
        actions={
          <Button variant="secondary" onClick={() => navigate('/reports')}>
            Generate Report
          </Button>
        }
      />

      <SampleDataBanner />

      {/* Case Selector */}
      <div className="flex flex-wrap gap-2">
        {SAMPLE_INVESTIGATIONS.map((item) => (
          <Button
            key={item.id}
            size="sm"
            variant={item.id === investigation.id ? 'primary' : 'secondary'}
            onClick={() => setSearchParams({ id: item.id })}
          >
            {item.id} ({item.verdict})
          </Button>
        ))}
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card
          className="lg:col-span-2"
          title={investigation.subject}
          subtitle={`Case ${investigation.id} • ${investigation.timestamp}`}
          action={
            <Badge
              tone={
                investigation.verdict === 'Phishing'
                  ? 'danger'
                  : investigation.verdict === 'Suspicious'
                  ? 'warning'
                  : 'success'
              }
            >
              Risk {investigation.riskScore}/100
            </Badge>
          }
        >
          <div className="space-y-4 text-xs">
            <div className="grid gap-3 rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-4 sm:grid-cols-2">
              <div>
                <span className="text-slate-400">From Address</span>
                <p className="mt-0.5 font-mono text-blue-300">
                  {investigation.sender}
                </p>
              </div>
              <div>
                <span className="text-slate-400">Reply-To Address</span>
                <p className="mt-0.5 font-mono text-purple-300">
                  {investigation.replyTo}
                </p>
              </div>
            </div>

            <div>
              <h3 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <ShieldAlert className="h-4 w-4 text-purple-400" />
                Detected Indicators
              </h3>
              <ul className="space-y-2">
                {investigation.indicators.map((ind) => (
                  <li
                    key={ind}
                    className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 px-3 py-2 text-slate-200"
                  >
                    {ind}
                  </li>
                ))}
              </ul>
            </div>

            <div>
              <h3 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <Server className="h-4 w-4 text-blue-400" />
                SMTP Relay Chain
              </h3>
              <ol className="space-y-2">
                {investigation.relayChain.map((hop, idx) => (
                  <li
                    key={hop}
                    className="flex items-center gap-3 rounded-lg border border-sentinel-border bg-sentinel-bg/60 px-3 py-2 font-mono text-slate-300"
                  >
                    <Badge tone="info">Hop {idx + 1}</Badge>
                    <span>{hop}</span>
                  </li>
                ))}
              </ol>
            </div>
          </div>
        </Card>

        <div className="space-y-6">
          <Card title="Protocol Authentication" subtitle="SPF / DKIM / DMARC">
            <div className="space-y-3 text-xs">
              {[
                { label: 'SPF Alignment', status: investigation.spf },
                { label: 'DKIM Signature', status: investigation.dkim },
                { label: 'DMARC Policy', status: investigation.dmarc },
              ].map((row) => (
                <div
                  key={row.label}
                  className="flex items-center justify-between rounded-lg border border-sentinel-border bg-sentinel-bg/60 px-3 py-2.5"
                >
                  <span className="text-slate-300">{row.label}</span>
                  <Badge tone={row.status === 'PASS' ? 'success' : 'danger'}>
                    {row.status}
                  </Badge>
                </div>
              ))}
            </div>
          </Card>

          <Card title="Origin & GeoLocation" subtitle="Earliest reliable node">
            <div className="space-y-3 text-xs">
              <div className="flex items-center gap-2.5 text-slate-200">
                <Globe className="h-4 w-4 text-purple-400" />
                <span className="font-mono text-purple-300">
                  {investigation.originIp}
                </span>
              </div>
              <p className="text-slate-400">{investigation.geoLocation}</p>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
