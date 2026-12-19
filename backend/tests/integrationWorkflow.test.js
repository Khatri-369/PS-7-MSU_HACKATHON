import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import app from '../src/app.js';
import { isSupabaseConfigured } from '../src/config/env.js';

let server;
let baseUrl;

test.before(async () => {
  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      baseUrl = `http://127.0.0.1:${addr.port}/api`;
      resolve();
    });
  });
});

test.after(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
});

async function uploadEml(filename, content, mimeType = 'message/rfc822') {
  const form = new FormData();
  const blob = new Blob([content], { type: mimeType });
  form.append('emailFile', blob, filename);

  const response = await fetch(`${baseUrl}/emails/scan`, {
    method: 'POST',
    body: form,
  });
  const json = await response.json();
  return { status: response.status, json };
}

test('Integration 1: GET /api/health and 404 handling', async () => {
  const healthRes = await fetch(`${baseUrl}/health`);
  const healthJson = await healthRes.json();
  assert.equal(healthRes.status, 200);
  assert.equal(healthJson.success, true);
  assert.equal(healthJson.data.integrations.mailparser.ready, true);

  const notFoundRes = await fetch(`${baseUrl}/non-existent-route`);
  assert.equal(notFoundRes.status, 404);
});

test('Integration 2: Legitimate email returns LOW risk and PASS auth', async () => {
  const eml = [
    'Received: from mail.github.com (192.30.252.1) by mx.org.local; Fri, 18 Dec 2026 21:00:00 +0000',
    'Authentication-Results: mx.org.local; spf=pass; dkim=pass; dmarc=pass',
    'From: "GitHub Docs" <notifications@github.com>',
    'To: developer@org.local',
    'Subject: Documentation Update',
    'Date: Fri, 18 Dec 2026 21:00:00 +0000',
    'Message-ID: <doc-1@github.com>',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'Read the release notes at https://docs.github.com/en',
  ].join('\r\n');

  const { status, json } = await uploadEml('legit.eml', eml);
  assert.equal(status, 200);
  assert.equal(json.success, true);
  assert.ok(json.data.investigationId.startsWith('MS-INV-'));
  assert.equal(json.data.headerForensics.authentication.spf.status, 'PASS');
  assert.equal(json.data.headerForensics.authentication.dkim.status, 'PASS');
  assert.equal(json.data.headerForensics.authentication.dmarc.status, 'PASS');
  assert.equal(json.data.threatScore.riskCategory, 'LOW');
});

test('Integration 3: Spam email with unencrypted HTTP link and missing auth', async () => {
  const eml = [
    'Received: from promo.bulkmailer.work (198.51.100.77) by mx.org.local; Fri, 18 Dec 2026 21:05:00 +0000',
    'From: "Deals" <offers@promo-deals-now.work>',
    'To: user@org.local',
    'Subject: Claim your free discount voucher today!',
    'Date: Fri, 18 Dec 2026 21:05:00 +0000',
    'Message-ID: <promo-99@bulkmailer.work>',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'Click here: http://promo-deals-now.work/claim',
  ].join('\r\n');

  const { status, json } = await uploadEml('spam.eml', eml);
  assert.equal(status, 200);
  assert.equal(json.data.headerForensics.authentication.spf.status, 'UNKNOWN');
  assert.equal(json.data.headerForensics.authentication.dkim.status, 'NONE');
  assert.ok(json.data.threatScore.riskScore > 0);
});

test('Integration 4: Phishing & Spoofed sender email triggers HIGH/CRITICAL', async () => {
  const eml = [
    'Received: from localhost (127.0.0.1) by mx.org.local; Fri, 18 Dec 2026 21:10:00 +0000',
    'Authentication-Results: mx.org.local; spf=fail; dkim=none; dmarc=fail',
    'From: "Microsoft Security" <alert@micr0soft-verify.xyz>',
    'Reply-To: harvest@external-drop.net',
    'To: victim@org.local',
    'Subject: URGENT: Account suspended - verify password now',
    'Date: Fri, 18 Dec 2026 21:10:00 +0000',
    'Message-ID: <phish-1@relay.other.net>',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'Verify immediately: https://auth.micr0soft-verify.xyz/login',
  ].join('\r\n');

  const { status, json } = await uploadEml('phishing.eml', eml);
  assert.equal(status, 200);
  assert.ok(['HIGH', 'CRITICAL'].includes(json.data.threatScore.riskCategory));
  const ids = json.data.headerForensics.findings.map((f) => f.id);
  assert.ok(ids.includes('HDR-REPLYTO-MISMATCH'));
  assert.ok(ids.includes('IMP-DOMAIN-MICROSOFT'));
});

test('Integration 5: Suspicious URLs (IP-based .exe + bit.ly shortener)', async () => {
  const eml = [
    'Received: from relay.example.org (203.0.113.5) by mx.org.local; Fri, 18 Dec 2026 21:12:00 +0000',
    'From: sender@example.org',
    'To: user@org.local',
    'Subject: Software update link',
    'Date: Fri, 18 Dec 2026 21:12:00 +0000',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'Download: http://198.51.100.42/drop/update.exe or https://bit.ly/3xYzAbc',
  ].join('\r\n');

  const { status, json } = await uploadEml('suspicious-url.eml', eml);
  assert.equal(status, 200);
  assert.equal(json.data.urlIntelligence.summary.totalUrls, 2);
  assert.ok(json.data.urlIntelligence.summary.critical >= 1);
});

test('Integration 6: Email with attachments extracts filenames without executing', async () => {
  const eml = [
    'From: sender@example.org',
    'To: user@org.local',
    'Subject: Attached payload',
    'Date: Fri, 18 Dec 2026 21:15:00 +0000',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="B1"',
    '',
    '--B1',
    'Content-Type: text/plain',
    '',
    'See attached.',
    '--B1',
    'Content-Type: application/octet-stream; name="invoice-update.exe"',
    'Content-Disposition: attachment; filename="invoice-update.exe"',
    '',
    'MZ-fake-attachment-bytes',
    '--B1--',
  ].join('\r\n');

  const { status, json } = await uploadEml('attachment.eml', eml);
  assert.equal(status, 200);
  assert.deepEqual(json.data.attachmentFilenames, ['invoice-update.exe']);
  assert.ok(json.data.threatScore.riskScore >= 30);

  // Verify temp upload directory is clean
  const tempDir = path.join(os.tmpdir(), 'mailsentinel-uploads');
  const leftover = await fs.readdir(tempDir);
  assert.equal(leftover.length, 0);
});

test('Integration 7: Malformed, binary-spoofed, empty, and wrong-extension uploads are rejected', async () => {
  const emptyRes = await uploadEml('empty.eml', '');
  assert.equal(emptyRes.status, 400);
  assert.equal(emptyRes.json.error.code, 'EMPTY_EMAIL_FILE');

  const binaryRes = await uploadEml(
    'spoofed.eml',
    new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00])
  );
  assert.equal(binaryRes.status, 400);
  assert.equal(binaryRes.json.error.code, 'INVALID_EMAIL_CONTENT');

  const malformedRes = await uploadEml('garbage.eml', 'just random text without headers');
  assert.equal(malformedRes.status, 400);
  assert.equal(malformedRes.json.error.code, 'INVALID_EMAIL_FORMAT');

  const wrongExtRes = await uploadEml('script.txt', 'From: a@b.com\r\nSubject: Hi\r\n\r\nBody');
  assert.equal(wrongExtRes.status, 400);
  assert.equal(wrongExtRes.json.error.code, 'INVALID_FILE_EXTENSION');
});

test('Integration 8: Protected AI endpoint & DB routes fail closed without auth', async () => {
  const expectedStatus = isSupabaseConfigured() ? 401 : 503;
  const expectedCode = isSupabaseConfigured() ? 'UNAUTHORIZED' : 'DATABASE_NOT_CONFIGURED';

  const aiRes = await fetch(`${baseUrl}/emails/analyze-ai`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ subject: 'Test' }),
  });
  assert.equal(aiRes.status, expectedStatus);
  const aiJson = await aiRes.json();
  assert.equal(aiJson.error.code, expectedCode);

  const historyRes = await fetch(`${baseUrl}/emails`);
  assert.equal(historyRes.status, expectedStatus);
  const historyJson = await historyRes.json();
  assert.equal(historyJson.error.code, expectedCode);

  const statsRes = await fetch(`${baseUrl}/emails/dashboard/stats`);
  assert.equal(statsRes.status, expectedStatus);

  const iocsRes = await fetch(`${baseUrl}/emails/intelligence/iocs`);
  assert.equal(iocsRes.status, expectedStatus);
});
