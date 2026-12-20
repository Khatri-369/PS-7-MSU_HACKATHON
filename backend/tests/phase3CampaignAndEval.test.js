import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  CORRELATION_DISCLAIMER,
  correlateInvestigations,
} from '../src/services/campaignCorrelationService.js';
import { runEvaluation } from '../src/services/evaluationService.js';

describe('Phase 3: Campaign Correlation Engine', () => {
  it('weights exact shared malicious IOCs much higher than subject similarity', () => {
    const result = correlateInvestigations([
      {
        investigationId: 'INV-IOC-1',
        subject: 'Invoice Alpha',
        sender: 'a@bad-actor-1.xyz',
        senderDomain: 'bad-actor-1.xyz',
        urls: [{ url: 'http://evil-phish.xyz/login', domain: 'evil-phish.xyz', risk_level: 'high', threat_intel_status: 'malicious' }],
        receivedChain: [{ ip: '198.51.100.77' }],
        riskScore: 90,
        riskCategory: 'CRITICAL',
        scannedAt: '2026-12-20T10:00:00.000Z',
      },
      {
        investigationId: 'INV-IOC-2',
        subject: 'Completely Different Subject Line',
        sender: 'b@bad-actor-2.top',
        senderDomain: 'bad-actor-2.top',
        urls: [{ url: 'http://evil-phish.xyz/login', domain: 'evil-phish.xyz', risk_level: 'critical', threat_intel_status: 'malicious' }],
        riskScore: 88,
        riskCategory: 'CRITICAL',
        scannedAt: '2026-12-20T11:00:00.000Z',
      },
      {
        investigationId: 'INV-SUBJ-1',
        subject: 'Quarterly Password Reset Verification Portal',
        sender: 'x@domain-one.org',
        senderDomain: 'domain-one.org',
        urls: [],
        riskScore: 10,
        riskCategory: 'LOW',
        scannedAt: '2026-12-20T10:00:00.000Z',
      },
      {
        investigationId: 'INV-SUBJ-2',
        subject: 'Quarterly Password Reset Verification Portal',
        sender: 'y@domain-two.org',
        senderDomain: 'domain-two.org',
        urls: [],
        riskScore: 10,
        riskCategory: 'LOW',
        scannedAt: '2026-12-20T10:05:00.000Z',
      },
    ], { minScore: 10 });

    const iocCluster = result.campaigns.find((c) => c.members.some((m) => m.investigationId === 'INV-IOC-1'));
    const subjCluster = result.campaigns.find((c) => c.members.some((m) => m.investigationId === 'INV-SUBJ-1'));

    assert.ok(iocCluster, 'Expected IOC-linked cluster');
    assert.ok(subjCluster, 'Expected subject-only cluster at minScore=10');
    assert.ok(
      iocCluster.peakScore > subjCluster.peakScore * 4,
      `Expected malicious IOC score (${iocCluster.peakScore}) to far exceed subject similarity (${subjCluster.peakScore})`
    );
    assert.equal(iocCluster.disclaimer, CORRELATION_DISCLAIMER);
    assert.match(iocCluster.disclaimer, /does NOT confirm/i);
  });

  it('never correlates private, loopback, or reserved IPs or generic free webmail domains', () => {
    const result = correlateInvestigations([
      {
        investigationId: 'INV-PRIV-1',
        subject: 'Alpha One',
        sender: 'alice@gmail.com',
        senderDomain: 'gmail.com',
        receivedChain: [{ ip: '10.0.0.1' }, { ip: '127.0.0.1' }, { ip: '192.168.1.5' }],
        urls: [],
        riskScore: 10,
        riskCategory: 'LOW',
      },
      {
        investigationId: 'INV-PRIV-2',
        subject: 'Beta Two',
        sender: 'bob@gmail.com',
        senderDomain: 'gmail.com',
        receivedChain: [{ ip: '10.0.0.1' }, { ip: '127.0.0.1' }, { ip: '192.168.1.5' }],
        urls: [],
        riskScore: 10,
        riskCategory: 'LOW',
      },
    ]);

    assert.equal(result.totalCampaigns, 0);
    assert.equal(result.uncorrelatedInvestigations, 2);
  });

  it('correlates shared public relay IPs and builds chronological cluster timeline', () => {
    const result = correlateInvestigations([
      {
        investigationId: 'INV-IP-2',
        subject: 'Wire Request Two',
        sender: 'c@other.net',
        senderDomain: 'other.net',
        receivedChain: [{ ip: '8.8.8.8' }],
        urls: [],
        riskScore: 65,
        riskCategory: 'HIGH',
        scannedAt: '2026-12-20T14:00:00.000Z',
      },
      {
        investigationId: 'INV-IP-1',
        subject: 'Invoice Request One',
        sender: 'd@another.net',
        senderDomain: 'another.net',
        receivedChain: [{ ip: '8.8.8.8' }],
        urls: [],
        riskScore: 70,
        riskCategory: 'HIGH',
        scannedAt: '2026-12-20T12:00:00.000Z',
      },
    ]);

    assert.equal(result.totalCampaigns, 1);
    assert.equal(result.campaigns[0].timeline[0].investigationId, 'INV-IP-1');
    assert.equal(result.campaigns[0].timeline[1].investigationId, 'INV-IP-2');
    assert.equal(result.campaigns[0].sharedIndicatorsSummary[0].type, 'public_ip');
    assert.deepEqual(result.campaigns[0].sharedIndicatorsSummary[0].values, ['8.8.8.8']);
  });
});

describe('Phase 3: Threat Detection Evaluation Engine', () => {
  it('runs the real offline deterministic pipeline with zero external calls and valid metrics', async () => {
    const evalResult = await runEvaluation({ threshold: 30 });

    assert.equal(evalResult.externalCallsMade, 0);
    assert.equal(evalResult.measuredFromRealPipeline, true);
    assert.equal(evalResult.corpus.containsPii, false);
    assert.equal(evalResult.sampleCount, 10);

    const cm = evalResult.confusionMatrix;
    assert.equal(cm.truePositives + cm.trueNegatives + cm.falsePositives + cm.falseNegatives, 10);

    assert.ok(evalResult.metrics.precision >= 0 && evalResult.metrics.precision <= 1);
    assert.ok(evalResult.metrics.recall >= 0 && evalResult.metrics.recall <= 1);
    assert.ok(evalResult.metrics.f1Score >= 0 && evalResult.metrics.f1Score <= 1);
    assert.ok(evalResult.metrics.falsePositiveRate >= 0 && evalResult.metrics.falsePositiveRate <= 1);
    assert.ok(evalResult.metrics.averageProcessingMs >= 0);
    assert.equal(evalResult.samples.length, 10);
  });
});
