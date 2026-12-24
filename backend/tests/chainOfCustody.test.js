import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  buildChainOfCustody,
  buildPortalIntegritySnapshot,
  computeCanonicalPayloadHash,
  computeSha256,
  sanitizeOriginalFilename,
  verifyEvidenceIntegrity,
  verifyPortalPayloadHash,
} from '../src/services/chainOfCustodyService.js';
import { scanEmlFile } from '../src/services/emailParserService.js';

test('computeSha256 produces reproducible digest on raw bytes including UTF-8 BOM', () => {
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  const emlBody = Buffer.from('From: a@example.com\r\nSubject: BOM Test\r\n\r\nHello', 'utf8');
  const rawWithBom = Buffer.concat([bom, emlBody]);

  const expected = crypto.createHash('sha256').update(rawWithBom).digest('hex');
  const hashWithBom = computeSha256(rawWithBom);
  const hashWithoutBom = computeSha256(emlBody);

  assert.equal(hashWithBom, expected);
  assert.notEqual(hashWithBom, hashWithoutBom);
});

test('scanEmlFile hashes exact original bytes BEFORE BOM stripping and attaches custody record', async () => {
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  const content = Buffer.from(
    [
      'From: sender@example.com',
      'To: recipient@example.com',
      'Subject: Chain of Custody Test',
      'Date: Fri, 18 Dec 2026 21:00:00 +0000',
      '',
      'Integrity verification body.',
    ].join('\r\n'),
    'utf8'
  );
  const originalBytes = Buffer.concat([bom, content]);
  const expectedHash = crypto.createHash('sha256').update(originalBytes).digest('hex');

  const tmpPath = path.join(os.tmpdir(), `ms-custody-${crypto.randomUUID()}.eml`);
  await fs.writeFile(tmpPath, originalBytes);

  const result = await scanEmlFile(tmpPath, {
    originalName: '../../evil/path/sample.eml',
    size: originalBytes.length,
  });

  assert.ok(result.chainOfCustody);
  assert.equal(result.chainOfCustody.hashAlgorithm, 'SHA-256');
  assert.equal(result.chainOfCustody.originalFileHash, expectedHash);
  assert.equal(result.chainOfCustody.fileSize, originalBytes.length);
  assert.equal(result.chainOfCustody.fileName, 'sample.eml');
  assert.equal(result.chainOfCustody.rawFileRetained, false);
  assert.ok(result.chainOfCustody.parserVersion.startsWith('mailparser@'));
  assert.ok(result.chainOfCustody.evidenceLayers.originalEvidence);
  assert.ok(result.chainOfCustody.evidenceLayers.aiInterpretations);
  assert.ok(result.chainOfCustody.integrityDisclaimer.includes('NOT prove'));

  // Confirm temp file was deleted
  await assert.rejects(() => fs.access(tmpPath));
});

test('verifyEvidenceIntegrity confirms match, detects tampering, and rejects invalid hex', () => {
  const original = Buffer.from('From: a@example.com\r\nSubject: Original\r\n\r\nBody');
  const tampered = Buffer.from('From: a@example.com\r\nSubject: Tampered\r\n\r\nBody');
  const expectedHash = computeSha256(original);

  const ok = verifyEvidenceIntegrity({ buffer: original, expectedSha256: expectedHash });
  assert.equal(ok.validRequest, true);
  assert.equal(ok.match, true);
  assert.equal(ok.verified, true);

  const bad = verifyEvidenceIntegrity({ buffer: tampered, expectedSha256: expectedHash });
  assert.equal(bad.validRequest, true);
  assert.equal(bad.match, false);
  assert.equal(bad.verified, false);

  const invalid = verifyEvidenceIntegrity({ buffer: original, expectedSha256: 'not-a-sha256' });
  assert.equal(invalid.validRequest, false);
});

test('sanitizeOriginalFilename strips traversal, separators, and control characters', () => {
  assert.equal(sanitizeOriginalFilename('..\\..\\Windows\\system32\\cmd.eml'), 'cmd.eml');
  assert.equal(sanitizeOriginalFilename('bad\x00name:test?.eml'), 'badname_test_.eml');
  assert.equal(sanitizeOriginalFilename(''), 'uploaded.eml');
});

test('buildChainOfCustody records all required custody fields', () => {
  const buf = Buffer.from('From: a@example.com\r\nSubject: X\r\n\r\nY');
  const custody = buildChainOfCustody({
    investigationId: 'MS-INV-20261219-ABC123',
    originalBuffer: buf,
    fileName: 'test.eml',
    fileSize: buf.length,
    uploadTimestamp: '2026-12-19T00:00:00.000Z',
    scanTimestamp: '2026-12-19T00:00:01.000Z',
    aiModel: 'gemini-2.5-flash',
    urlIntelTimestamp: '2026-12-19T00:00:00.500Z',
    analysisStatus: 'completed',
  });

  assert.equal(custody.investigationId, 'MS-INV-20261219-ABC123');
  assert.equal(custody.aiModel, 'gemini-2.5-flash');
  assert.equal(custody.urlIntelTimestamp, '2026-12-19T00:00:00.500Z');
  assert.equal(custody.analysisStatus, 'completed');
});

test('scanEmlFile parses .eml with leading blank lines while preserving raw SHA-256 hash', async () => {
  const originalBytes = Buffer.from(
    [
      '',
      'From: security-alert@sample-bank.example',
      'To: analyst@example.com',
      'Date: Fri, 19 Dec 2026 10:30:00 +0530',
      'Subject: URGENT: Your Bank Account Will Be Suspended',
      'Content-Type: text/plain; charset=UTF-8',
      '',
      'Please verify at http://example.com/account-verification',
    ].join('\r\n'),
    'utf8'
  );
  const expectedHash = crypto.createHash('sha256').update(originalBytes).digest('hex');

  const tmpPath = path.join(os.tmpdir(), `ms-leading-nl-${crypto.randomUUID()}.eml`);
  await fs.writeFile(tmpPath, originalBytes);

  const result = await scanEmlFile(tmpPath, {
    originalName: 'Untitled.eml',
    size: originalBytes.length,
  });

  assert.equal(result.sender, 'security-alert@sample-bank.example');
  assert.equal(result.subject, 'URGENT: Your Bank Account Will Be Suspended');
  assert.equal(result.chainOfCustody.originalFileHash, expectedHash);
  assert.ok(result.urls.includes('http://example.com/account-verification'));
});

test('portal handoff SHA-256 verifies unaltered case details and detects tampering', () => {
  const snapshot = buildPortalIntegritySnapshot({
    investigation_id: 'MS-INV-20261221-TEST01',
    sha256_hash: 'a'.repeat(64),
    sender: 'attacker@evil.xyz',
    subject: 'Urgent Wire Transfer',
    risk_score: 92,
    risk_category: 'CRITICAL',
    ai_classification: 'PHISHING',
    reported_note: 'Submitted by user',
    escalation_reason: 'High-risk BEC confirmed',
  });

  const sealedHash = computeCanonicalPayloadHash(snapshot);
  assert.match(sealedHash, /^[a-f0-9]{64}$/);

  const valid = verifyPortalPayloadHash({ snapshot, expectedSha256: sealedHash });
  assert.equal(valid.verified, true);
  assert.equal(valid.match, true);

  // Simulate tampering of risk_score between portals
  const tamperedSnapshot = buildPortalIntegritySnapshot({
    ...snapshot,
    risk_score: 10,
    risk_category: 'LOW',
  });
  const tampered = verifyPortalPayloadHash({
    snapshot: tamperedSnapshot,
    expectedSha256: sealedHash,
  });
  assert.equal(tampered.verified, false);
  assert.equal(tampered.match, false);
});
