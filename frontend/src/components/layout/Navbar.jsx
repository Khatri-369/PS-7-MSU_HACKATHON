import { ShieldAlert } from 'lucide-react';
import Badge from '../common/Badge.jsx';

export default function Navbar() {
  return (
    <header className="sticky top-0 z-20 border-b border-sentinel-border bg-sentinel-surface/90 backdrop-blur">
      <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3 sm:px-6">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-500/15 text-sky-400 ring-1 ring-sky-500/30">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight text-white">
              MailSentinel
            </h1>
            <p className="text-xs text-slate-400">
              AI Email Threat Forensics &amp; Origin Intelligence
            </p>
          </div>
        </div>

        <Badge tone="info">v1.0 Foundation</Badge>
      </div>
    </header>
  );
}
