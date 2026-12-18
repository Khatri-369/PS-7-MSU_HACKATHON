import { useState } from 'react';
import { Download, FileText } from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import SampleDataBanner from '../components/common/SampleDataBanner.jsx';
import { SAMPLE_REPORTS } from '../data/sampleForensicData.js';

export default function ReportsPage() {
  const [selectedReport, setSelectedReport] = useState(SAMPLE_REPORTS[0]);

  function handleDownloadJson(report) {
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${report.id}-sample-report.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Forensic Reports"
        subtitle="Structured incident dossiers and chain-of-custody summaries for institutional and legal review."
        badgeText="Sample Reports"
      />

      <SampleDataBanner />

      <div className="grid gap-6 lg:grid-cols-3">
        <Card
          className="lg:col-span-2"
          title="Available Forensic Dossiers"
          subtitle="Select a sample report to preview or download JSON metadata"
        >
          <div className="space-y-3">
            {SAMPLE_REPORTS.map((rep) => (
              <div
                key={rep.id}
                className={`flex flex-col justify-between gap-3 rounded-xl border p-4 transition-colors sm:flex-row sm:items-center ${
                  selectedReport.id === rep.id
                    ? 'border-purple-500/50 bg-purple-950/20'
                    : 'border-sentinel-border bg-sentinel-bg/60 hover:border-slate-700'
                }`}
              >
                <div className="flex items-start gap-3">
                  <FileText className="mt-0.5 h-5 w-5 shrink-0 text-blue-400" />
                  <div>
                    <p className="text-sm font-semibold text-white">
                      {rep.title}
                    </p>
                    <p className="mt-0.5 text-xs text-slate-400">
                      {rep.id} • {rep.createdAt} • {rep.casesIncluded} cases
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => setSelectedReport(rep)}
                  >
                    Preview
                  </Button>
                  <Button
                    size="sm"
                    onClick={() => handleDownloadJson(rep)}
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card title="Report Preview" subtitle={selectedReport.id}>
          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Status</span>
              <Badge tone="success">{selectedReport.status}</Badge>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Format</span>
              <span className="text-slate-200">{selectedReport.format}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Cases Included</span>
              <span className="text-slate-200">
                {selectedReport.casesIncluded}
              </span>
            </div>
            <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/80 p-3 text-slate-300">
              This preview summarizes sample forensic findings, authentication
              verdicts, and relay-chain provenance for{' '}
              <span className="font-semibold text-white">
                {selectedReport.title}
              </span>
              .
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
