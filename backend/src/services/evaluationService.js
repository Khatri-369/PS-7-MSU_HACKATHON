import { simpleParser } from 'mailparser';
import { EVALUATION_CORPUS, EVALUATION_CORPUS_METADATA } from '../data/evaluationCorpus.js';
import { analyzeEmailHeaders } from './headerForensicsService.js';
import { calculateThreatScore } from './threatScoringService.js';
import { analyzeUrls } from './urlThreatService.js';
import { extractUrls } from './emailParserService.js';

let latestEvaluation = null;

function safeDiv(num, den) {
  return den === 0 ? 0 : Number((num / den).toFixed(4));
}

/**
 * Evaluates the real deterministic MailSentinel pipeline against a labelled corpus offline.
 * Never visits external URLs, never executes attachments, and never uses live AI during offline evaluation.
 */
export async function runEvaluation({ corpus = EVALUATION_CORPUS, threshold = 30 } = {}) {
  const startedAt = new Date().toISOString();
  const sampleResults = [];

  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  let totalProcessingMs = 0;

  for (const sample of corpus) {
    const t0 = performance.now();
    const parsed = await simpleParser(Buffer.from(sample.rawEml, 'utf8'));
    const textBody = parsed.text || '';
    const htmlBody = typeof parsed.html === 'string' ? parsed.html : '';
    const urls = extractUrls(textBody, htmlBody);
    const headerForensics = analyzeEmailHeaders(parsed);

    // Offline-only evaluation: NEVER call external APIs or visit suspicious URLs
    const urlIntelligence = await analyzeUrls(urls, { enableExternalIntel: false });

    const threatScore = calculateThreatScore({
      subject: parsed.subject || '',
      sender: parsed.from?.text || '',
      body: textBody,
      urls,
      headerForensics,
      urlIntelligence,
      aiAnalysis: { status: 'unavailable', reason: 'Skipped during offline deterministic evaluation.' },
    });

    const elapsedMs = Number((performance.now() - t0).toFixed(2));
    totalProcessingMs += elapsedMs;

    const predictedMalicious = threatScore.riskScore >= threshold;
    const actualMalicious = sample.groundTruth === 'malicious';

    let outcome = 'TN';
    if (actualMalicious && predictedMalicious) {
      tp += 1;
      outcome = 'TP';
    } else if (!actualMalicious && !predictedMalicious) {
      tn += 1;
      outcome = 'TN';
    } else if (!actualMalicious && predictedMalicious) {
      fp += 1;
      outcome = 'FP';
    } else {
      fn += 1;
      outcome = 'FN';
    }

    sampleResults.push({
      id: sample.id,
      category: sample.category,
      subject: parsed.subject || '(No Subject)',
      groundTruth: sample.groundTruth,
      predictedLabel: predictedMalicious ? 'malicious' : 'benign',
      outcome,
      riskScore: threatScore.riskScore,
      riskCategory: threatScore.riskCategory,
      triggeredRules: (threatScore.breakdown?.reasons || []).map((r) => r.ruleId),
      processingMs: elapsedMs,
    });
  }

  const precision = safeDiv(tp, tp + fp);
  const recall = safeDiv(tp, tp + fn);
  const f1Score = precision + recall === 0 ? 0 : Number(((2 * precision * recall) / (precision + recall)).toFixed(4));
  const falsePositiveRate = safeDiv(fp, fp + tn);
  const accuracy = safeDiv(tp + tn, corpus.length);
  const averageProcessingMs = corpus.length === 0 ? 0 : Number((totalProcessingMs / corpus.length).toFixed(2));

  const result = {
    executedAt: startedAt,
    corpus: EVALUATION_CORPUS_METADATA,
    mode: 'offline-deterministic-pipeline',
    decisionThreshold: threshold,
    externalCallsMade: 0,
    measuredFromRealPipeline: true,
    methodologyNote:
      'Runs mailparser + headerForensicsService + offline urlThreatService heuristics + deterministic threatScoringService. External URLhaus/DNS/IP/Gemini APIs are disabled during evaluation for safety and reproducibility. Gemini output confidence is NOT treated as a calibrated probability.',
    sampleCount: corpus.length,
    confusionMatrix: {
      truePositives: tp,
      trueNegatives: tn,
      falsePositives: fp,
      falseNegatives: fn,
    },
    metrics: {
      precision,
      recall,
      f1Score,
      falsePositiveRate,
      accuracy,
      averageProcessingMs,
    },
    samples: sampleResults,
  };

  latestEvaluation = result;
  return result;
}

export async function getLatestEvaluation() {
  if (!latestEvaluation) {
    return runEvaluation();
  }
  return latestEvaluation;
}
