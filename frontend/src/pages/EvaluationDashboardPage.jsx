import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  FlaskConical,
  Play,
  ShieldCheck,
} from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import LoadingSpinner from '../components/common/LoadingSpinner.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import {
  fetchEvaluationSummary,
  runDetectionEvaluation,
} from '../services/emailApi.js';
import { hasAuthToken } from '../utils/investigationData.js';

function pct(val) {
  return `${(Number(val || 0) * 100).toFixed(1)}%`;
}

function getOutcomeTone(outcome) {
  if (outcome === 'TP' || outcome === 'TN') return 'success';
  if (outcome === 'FP') return 'warning';
  return 'danger';
}

export default function EvaluationDashboardPage() {
  const [data, setData] = useState(null);
  const [threshold, setThreshold] = useState(30);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');

  const loadSummary = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetchEvaluationSummary();
      setData(res);
      if (res?.decisionThreshold) setThreshold(res.decisionThreshold);
    } catch (err) {
      setError(err.message || 'Failed to load evaluation metrics.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSummary();
  }, [loadSummary]);

  async function handleRerun() {
    setRunning(true);
    setError('');
    try {
      const res = await runDetectionEvaluation({ threshold });
      setData(res);
    } catch (err) {
      setError(err.message || 'Sign in to re-run evaluation.');
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Detection Evaluation Dashboard"
        subtitle="Measured offline accuracy of the real deterministic MailSentinel pipeline on a labelled zero-PII corpus."
        badgeText="SYNTHETIC EVALUATION CORPUS"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={threshold}
              onChange={(e) => setThreshold(Number(e.target.value))}
              className="rounded-lg border border-sentinel-border bg-sentinel-bg px-3 py-2 text-xs text-slate-100 focus:border-purple-500 focus:outline-none"
              aria-label="Decision threshold"
            >
              <option value={30}>Threshold ≥ 30 (MEDIUM+)</option>
              <option value={45}>Threshold ≥ 45</option>
              <option value={60}>Threshold ≥ 60 (HIGH+)</option>
            </select>
            <Button
              size="sm"
              disabled={running || !hasAuthToken()}
              onClick={handleRerun}
              title={hasAuthToken() ? 'Re-run evaluation' : 'Sign in to re-run evaluation'}
            >
              <Play className="h-3.5 w-3.5" />
              {running ? 'Running...' : 'Re-run Evaluation'}
            </Button>
          </div>
        }
      />

      {error && (
        <ErrorAlert title="Evaluation Error" message={error} onDismiss={() => setError('')} />
      )}

      {loading ? (
        <Card>
          <div className="py-12">
            <LoadingSpinner label="Running offline deterministic evaluation..." />
          </div>
        </Card>
      ) : data ? (
        <>
          <div className="rounded-xl border border-purple-500/30 bg-purple-950/20 px-4 py-3 text-xs text-purple-100">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="purple">
                <FlaskConical className="h-3.5 w-3.5" />
                {data.corpus?.label}
              </Badge>
              <Badge tone="neutral">License: {data.corpus?.license}</Badge>
              <Badge tone="success">
                <ShieldCheck className="h-3.5 w-3.5" />
                External Calls: {data.externalCallsMade}
              </Badge>
            </div>
            <p className="mt-2 leading-relaxed text-slate-300">{data.methodologyNote}</p>
          </div>

          {/* Primary Metrics */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
            <Card>
              <span className="text-xs text-slate-400">Precision</span>
              <p className="mt-1 text-2xl font-bold text-white">{pct(data.metrics?.precision)}</p>
            </Card>
            <Card>
              <span className="text-xs text-slate-400">Recall</span>
              <p className="mt-1 text-2xl font-bold text-blue-300">{pct(data.metrics?.recall)}</p>
            </Card>
            <Card>
              <span className="text-xs text-slate-400">F1 Score</span>
              <p className="mt-1 text-2xl font-bold text-purple-300">{pct(data.metrics?.f1Score)}</p>
            </Card>
            <Card>
              <span className="text-xs text-slate-400">False Positive Rate</span>
              <p className="mt-1 text-2xl font-bold text-emerald-300">
                {pct(data.metrics?.falsePositiveRate)}
              </p>
            </Card>
            <Card>
              <span className="text-xs text-slate-400">Avg Processing Time</span>
              <p className="mt-1 text-2xl font-bold text-slate-100">
                {data.metrics?.averageProcessingMs ?? 0} ms
              </p>
            </Card>
          </div>

          {/* Confusion Matrix */}
          <Card
            title="Confusion Matrix"
            subtitle={`Evaluated ${data.sampleCount} labelled samples at threshold riskScore ≥ ${data.decisionThreshold} • Last run: ${new Date(data.executedAt).toUTCString()}`}
            action={
              <Badge tone="info">
                <Activity className="h-3.5 w-3.5" />
                Accuracy: {pct(data.metrics?.accuracy)}
              </Badge>
            }
          >
            <div className="grid gap-3 sm:grid-cols-4">
              <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-4 text-center">
                <span className="text-xs text-emerald-300">True Positives (TP)</span>
                <p className="mt-1 text-2xl font-bold text-white">
                  {data.confusionMatrix?.truePositives ?? 0}
                </p>
              </div>
              <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-4 text-center">
                <span className="text-xs text-emerald-300">True Negatives (TN)</span>
                <p className="mt-1 text-2xl font-bold text-white">
                  {data.confusionMatrix?.trueNegatives ?? 0}
                </p>
              </div>
              <div className="rounded-xl border border-amber-500/30 bg-amber-950/20 p-4 text-center">
                <span className="text-xs text-amber-300">False Positives (FP)</span>
                <p className="mt-1 text-2xl font-bold text-white">
                  {data.confusionMatrix?.falsePositives ?? 0}
                </p>
              </div>
              <div className="rounded-xl border border-red-500/30 bg-red-950/20 p-4 text-center">
                <span className="text-xs text-red-300">False Negatives (FN)</span>
                <p className="mt-1 text-2xl font-bold text-white">
                  {data.confusionMatrix?.falseNegatives ?? 0}
                </p>
              </div>
            </div>
          </Card>

          {/* Per-sample table */}
          <Card
            title="Per-Sample Pipeline Results"
            subtitle="Kept strictly separate from real user investigations"
          >
            <div className="overflow-x-auto">
              <table className="w-full min-w-[820px] text-left text-xs">
                <thead className="border-b border-sentinel-border text-slate-400">
                  <tr>
                    <th className="px-3 py-2.5">Sample ID</th>
                    <th className="px-3 py-2.5">Subject &amp; Category</th>
                    <th className="px-3 py-2.5">Ground Truth</th>
                    <th className="px-3 py-2.5">Score</th>
                    <th className="px-3 py-2.5">Outcome</th>
                    <th className="px-3 py-2.5">Triggered Rules</th>
                    <th className="px-3 py-2.5 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-sentinel-border/60">
                  {(data.samples || []).map((s) => (
                    <tr key={s.id} className="hover:bg-slate-800/30">
                      <td className="px-3 py-2.5 font-mono text-blue-300">{s.id}</td>
                      <td className="px-3 py-2.5">
                        <p className="font-medium text-slate-100">{s.subject}</p>
                        <p className="text-[11px] text-slate-500">{s.category}</p>
                      </td>
                      <td className="px-3 py-2.5">
                        <Badge tone={s.groundTruth === 'malicious' ? 'danger' : 'success'}>
                          {s.groundTruth}
                        </Badge>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-slate-200">
                        {s.riskScore}/100 ({s.riskCategory})
                      </td>
                      <td className="px-3 py-2.5">
                        <Badge tone={getOutcomeTone(s.outcome)}>{s.outcome}</Badge>
                      </td>
                      <td className="max-w-xs px-3 py-2.5 font-mono text-[11px] text-purple-300">
                        {s.triggeredRules?.length ? s.triggeredRules.join(', ') : '—'}
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-slate-400">
                        {s.processingMs} ms
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      ) : null}
    </div>
  );
}
