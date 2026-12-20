import { Clock, Globe, Server } from 'lucide-react';
import Badge from '../common/Badge.jsx';
import Card from '../common/Card.jsx';

function getTimestampTone(type) {
  if (type === 'email-reported') return 'warning';
  if (type === 'workflow-audit') return 'purple';
  return 'info';
}

export function IpIntelligenceCard({ ipIntelligence }) {
  const results = ipIntelligence?.results || [];
  if (!ipIntelligence && results.length === 0) return null;

  return (
    <Card
      className="print-surface"
      title="IP Geolocation & ASN Intelligence"
      subtitle={
        ipIntelligence?.disclaimer ||
        'IP geolocation identifies an approximate ISP/network location, not the attacker\'s exact physical location.'
      }
      action={
        <Badge tone="info">
          <Globe className="h-3.5 w-3.5" />
          {results.length} IP(s)
        </Badge>
      }
    >
      {results.length === 0 ? (
        <p className="text-xs text-slate-400">
          No relay IP addresses extracted from Received headers.
        </p>
      ) : (
        <div className="space-y-2.5 text-xs">
          {results.map((item) => (
            <div
              key={`${item.ip}-${item.category}`}
              className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-purple-300">{item.ip}</span>
                <div className="flex flex-wrap gap-1.5">
                  <Badge tone={item.eligibleForGeolocation ? 'info' : 'neutral'}>
                    {item.category}
                  </Badge>
                  <Badge
                    tone={
                      item.status === 'resolved'
                        ? 'success'
                        : item.status === 'skipped-non-public'
                          ? 'neutral'
                          : 'warning'
                    }
                  >
                    {item.status}
                  </Badge>
                </div>
              </div>

              {item.status === 'resolved' && item.location ? (
                <div className="mt-2 grid gap-2 text-slate-300 sm:grid-cols-2">
                  <p>
                    Approx. Location:{' '}
                    <span className="font-medium text-white">
                      {[item.location.city, item.location.region, item.location.country]
                        .filter(Boolean)
                        .join(', ') || 'Unavailable'}
                    </span>
                  </p>
                  <p>
                    Network / ASN:{' '}
                    <span className="font-mono text-blue-300">
                      {[item.network?.asn, item.network?.isp || item.network?.org]
                        .filter(Boolean)
                        .join(' • ') || 'Unavailable'}
                    </span>
                  </p>
                </div>
              ) : (
                <p className="mt-1.5 text-slate-400">
                  {item.reason || 'Geolocation unavailable (no location fabricated).'}
                </p>
              )}

              <p className="mt-1 text-[11px] text-slate-500">
                Source: {item.source} • Lookup:{' '}
                {item.lookupTimestamp ? new Date(item.lookupTimestamp).toUTCString() : 'N/A'}
                {item.cached ? ' (cached)' : ''}
              </p>
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}

export function DomainIntelligenceCard({ domainIntelligence }) {
  if (!domainIntelligence) return null;

  return (
    <Card
      className="print-surface"
      title="Live Domain DNS / MX / SPF / DMARC"
      subtitle={`Sender domain: ${domainIntelligence.domain || 'N/A'} • Source: ${domainIntelligence.source}`}
      action={
        <Badge
          tone={
            domainIntelligence.status === 'resolved'
              ? 'success'
              : domainIntelligence.status === 'skipped'
                ? 'neutral'
                : 'warning'
          }
        >
          <Server className="h-3.5 w-3.5" />
          {domainIntelligence.status}
        </Badge>
      }
    >
      {domainIntelligence.status !== 'resolved' ? (
        <p className="text-xs text-slate-400">
          {domainIntelligence.reason || 'DNS intelligence unavailable for this domain.'}
        </p>
      ) : (
        <div className="space-y-3 text-xs">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
              <span className="text-slate-400">MX Records ({domainIntelligence.mxRecords?.length || 0})</span>
              {domainIntelligence.mxRecords?.length > 0 ? (
                <ul className="mt-1 space-y-1 break-all font-mono text-[11px] text-blue-300">
                  {domainIntelligence.mxRecords.map((mx) => (
                    <li key={`${mx.priority}-${mx.exchange}`}>
                      [{mx.priority}] {mx.exchange}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-slate-400">No MX records found.</p>
              )}
            </div>
            <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
              <span className="text-slate-400">DNS A Records ({domainIntelligence.aRecords?.length || 0})</span>
              {domainIntelligence.aRecords?.length > 0 ? (
                <p className="mt-1 break-all font-mono text-[11px] text-purple-300">
                  {domainIntelligence.aRecords.join(', ')}
                </p>
              ) : (
                <p className="mt-1 text-slate-400">No IPv4 A records found.</p>
              )}
            </div>
          </div>

          <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
            <span className="text-slate-400">DNS SPF Record</span>
            <p className="mt-1 break-all font-mono text-[11px] text-slate-200">
              {domainIntelligence.spfRecord || 'Not published in DNS'}
            </p>
          </div>

          <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-slate-400">DNS DMARC Record</span>
              {domainIntelligence.dmarcPolicy && (
                <Badge tone={domainIntelligence.dmarcPolicy === 'reject' ? 'success' : 'warning'}>
                  p={domainIntelligence.dmarcPolicy}
                </Badge>
              )}
            </div>
            <p className="mt-1 break-all font-mono text-[11px] text-slate-200">
              {domainIntelligence.dmarcRecord || 'Not published in DNS'}
            </p>
          </div>
        </div>
      )}
    </Card>
  );
}

export function InvestigationTimelineCard({ timeline = [] }) {
  if (!Array.isArray(timeline) || timeline.length === 0) return null;

  return (
    <Card
      className="print-surface"
      title="Evidence-Based Investigation Timeline"
      subtitle="Chronological events distinguishing email-reported timestamps from platform processing timestamps"
      action={
        <Badge tone="info">
          <Clock className="h-3.5 w-3.5" />
          {timeline.length} Events
        </Badge>
      }
    >
      <ol className="space-y-2.5 text-xs">
        {timeline.map((evt) => (
          <li
            key={evt.id}
            className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-slate-100">{evt.event}</span>
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge tone={getTimestampTone(evt.timestampType)}>{evt.timestampType}</Badge>
                <Badge tone="neutral">{evt.evidenceCategory}</Badge>
              </div>
            </div>
            <p className="mt-1 font-mono text-[11px] text-blue-300">
              {new Date(evt.timestamp).toUTCString()}
            </p>
            <p className="mt-1 text-slate-200">{evt.finding}</p>
            <p className="mt-0.5 text-[11px] text-slate-500">
              Source: {evt.source} • Confidence: {evt.confidence}
            </p>
          </li>
        ))}
      </ol>
    </Card>
  );
}
