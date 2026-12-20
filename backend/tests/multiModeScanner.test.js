import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { validateScreenshotAiResponse } from '../src/services/aiService.js';
import {
  scanPastedEmail,
  scanScreenshotFile,
} from '../src/services/emailParserService.js';

test('scanPastedEmail analyzes plain text without fabricating SPF/DKIM/DMARC FAIL', async () => {
  const result = await scanPastedEmail({
    rawText: 'Urgent! Verify your account at http://198.51.100.10/login.exe immediately.',
    sender: 'alert@micr0soft-help.xyz',
    subject: 'Password Expiring',
    replyTo: 'drop@external.net',
  });

  assert.equal(result.inputMode, 'pasted-text');
  assert.equal(result.headerForensics.authentication.spf.status, 'UNKNOWN');
  assert.equal(result.headerForensics.authentication.dkim.status, 'NONE');
  assert.equal(result.headerForensics.authentication.dmarc.status, 'UNKNOWN');
  assert.ok(result.urls.includes('http://198.51.100.10/login.exe'));
  assert.ok(result.chainOfCustody.originalFileHash.length === 64);
  assert.ok(result.threatScore.riskScore > 0);
});

test('scanPastedEmail parses full raw RFC 5322 headers when pasted', async () => {
  const raw = [
    'Received: from mail.example.org (198.51.100.2) by mx.target.org; Sun, 20 Dec 2026 10:00:00 +0000',
    'Authentication-Results: mx.target.org; spf=pass; dkim=pass; dmarc=pass',
    'From: team@example.org',
    'To: user@target.org',
    'Subject: Weekly Notes',
    'Date: Sun, 20 Dec 2026 10:00:00 +0000',
    '',
    'See https://docs.example.org/notes',
  ].join('\r\n');

  const result = await scanPastedEmail({ rawText: raw });
  assert.equal(result.inputMode, 'pasted-raw-eml');
  assert.equal(result.headerForensics.authentication.spf.status, 'PASS');
  assert.equal(result.headerForensics.authentication.dkim.status, 'PASS');
  assert.equal(result.headerForensics.authentication.dmarc.status, 'PASS');
  assert.equal(result.receivedHeaders.length, 1);
});

test('scanPastedEmail rejects empty input', async () => {
  await assert.rejects(
    () => scanPastedEmail({ rawText: '   ' }),
    (err) => err.statusCode === 400 && err.code === 'EMPTY_EMAIL_TEXT'
  );
});

test('scanScreenshotFile rejects fake non-image bytes and deletes temp file', async () => {
  const tmpPath = path.join(os.tmpdir(), `ms-fake-img-${crypto.randomUUID()}.png`);
  await fs.writeFile(tmpPath, Buffer.from('MZ-not-a-real-png'));

  await assert.rejects(
    () => scanScreenshotFile(tmpPath, { originalName: 'fake.png', size: 17 }),
    (err) => err.statusCode === 400 && err.code === 'INVALID_IMAGE_CONTENT'
  );

  // Confirm temp file was deleted on failure
  await assert.rejects(() => fs.access(tmpPath));
});

test('validateScreenshotAiResponse validates fields and filters non-http URLs', () => {
  const validated = validateScreenshotAiResponse(
    JSON.stringify({
      classification: 'PHISHING',
      confidence: 88,
      risk_score: 84,
      extracted_sender: 'alert@evil.xyz',
      extracted_subject: 'Urgent Login',
      extracted_body: 'Click below',
      extracted_urls: ['https://evil.xyz/login', 'javascript:alert(1)', 'ftp://bad.test'],
      summary: 'Fake login screen.',
      findings: ['Urgency cue'],
      evidence: ['Urgent Login'],
      recommended_actions: ['Report email'],
    })
  );

  assert.equal(validated.classification, 'PHISHING');
  assert.deepEqual(validated.extracted_urls, ['https://evil.xyz/login']);
});
