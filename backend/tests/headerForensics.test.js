import assert from 'node:assert/strict';
import test from 'node:test';
import {
  analyzeEmailHeaders,
  evaluateAuthenticationHeaders,
} from '../src/services/headerForensicsService.js';

test('missing SPF/DKIM/DMARC headers are marked UNKNOWN or NONE, never FAIL', () => {
  const result = analyzeEmailHeaders({
    from: { text: 'Alice <alice@example.com>' },
    messageId: '<123@example.com>',
    headerLines: [
      { key: 'from', line: 'From: Alice <alice@example.com>' },
      {
        key: 'received',
        line: 'Received: from mail.example.com (198.51.100.10) by mx.target.org; Fri, 18 Dec 2026 21:00:00 +0000',
      },
    ],
  });

  assert.equal(result.authentication.spf.status, 'UNKNOWN');
  assert.equal(result.authentication.dkim.status, 'NONE');
  assert.equal(result.authentication.dmarc.status, 'UNKNOWN');
  assert.equal(result.authentication.spf.verified, false);
  assert.equal(
    result.findings.some((f) => f.category === 'authentication' && f.severity === 'high'),
    false
  );
});

test('distinguishes PASS, FAIL, NONE, and UNKNOWN from Authentication-Results and DKIM-Signature', () => {
  const auth = evaluateAuthenticationHeaders([
    {
      key: 'authentication-results',
      line: 'Authentication-Results: mx.target.org; spf=pass; dmarc=none',
    },
    {
      key: 'dkim-signature',
      line: 'DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel1;',
    },
  ]);

  assert.equal(auth.spf.status, 'PASS');
  assert.equal(auth.dmarc.status, 'NONE');
  assert.equal(auth.dkim.status, 'UNKNOWN');
  assert.equal(auth.dkim.signaturePresent, true);
  assert.equal(auth.spf.verified, false);

  const failAuth = evaluateAuthenticationHeaders([
    {
      key: 'authentication-results',
      line: 'Authentication-Results: mx.target.org; spf=softfail; dkim=fail; dmarc=fail',
    },
  ]);

  assert.equal(failAuth.spf.status, 'FAIL');
  assert.equal(failAuth.dkim.status, 'FAIL');
  assert.equal(failAuth.dmarc.status, 'FAIL');
});

test('detects mismatched From and Reply-To, suspicious domain, and brand impersonation', () => {
  const result = analyzeEmailHeaders({
    from: { text: '"Microsoft Security" <alert@micr0soft-verify.xyz>' },
    replyTo: { text: 'steal@external-drop.net' },
    messageId: '<99@relay.otherhost.net>',
    headerLines: [
      { key: 'from', line: 'From: "Microsoft Security" <alert@micr0soft-verify.xyz>' },
      { key: 'reply-to', line: 'Reply-To: steal@external-drop.net' },
      { key: 'return-path', line: 'Return-Path: <bounce@mailer-99.xyz>' },
      {
        key: 'authentication-results',
        line: 'Authentication-Results: mx.target.org; spf=fail; dkim=none; dmarc=fail',
      },
      {
        key: 'received',
        line: 'Received: from localhost (127.0.0.1) by mx.target.org; Fri, 18 Dec 2026 21:00:00 +0000',
      },
    ],
  });

  assert.equal(result.extracted.fromAddress, 'alert@micr0soft-verify.xyz');
  assert.equal(result.extracted.replyToAddress, 'steal@external-drop.net');
  assert.equal(result.extracted.returnPath, 'bounce@mailer-99.xyz');
  assert.equal(result.extracted.senderDomain, 'micr0soft-verify.xyz');
  assert.equal(result.extracted.messageIdDomain, 'relay.otherhost.net');

  const ids = result.findings.map((f) => f.id);
  assert.ok(ids.includes('HDR-REPLYTO-MISMATCH'));
  assert.ok(ids.includes('DOM-RISKY-TLD'));
  assert.ok(ids.includes('IMP-DOMAIN-MICROSOFT'));
  assert.ok(ids.includes('AUTH-SPF-FAIL'));
  assert.ok(ids.includes('AUTH-DMARC-FAIL'));
  assert.ok(ids.includes('RCV-SUSPICIOUS-HELO'));

  const replyToFinding = result.findings.find((f) => f.id === 'HDR-REPLYTO-MISMATCH');
  assert.equal(replyToFinding.classification, 'verified-header-fact');
  assert.equal(replyToFinding.severity, 'high');

  const spfFinding = result.findings.find((f) => f.id === 'AUTH-SPF-FAIL');
  assert.equal(spfFinding.classification, 'reported-mta-claim');
});

test('detects Received chain timestamp inversion and missing Received headers', () => {
  const noReceived = analyzeEmailHeaders({
    from: { text: 'sender@example.com' },
    headerLines: [{ key: 'from', line: 'From: sender@example.com' }],
  });
  assert.ok(noReceived.findings.some((f) => f.id === 'RCV-MISSING-RECEIVED-HEADERS'));

  const inverted = analyzeEmailHeaders({
    from: { text: 'sender@example.com' },
    headerLines: [
      {
        key: 'received',
        line: 'Received: from hop2.example.com (198.51.100.2) by mx.target.org; Fri, 18 Dec 2026 20:00:00 +0000',
      },
      {
        key: 'received',
        line: 'Received: from hop1.example.com (203.0.113.5) by hop2.example.com; Fri, 18 Dec 2026 21:00:00 +0000',
      },
    ],
  });
  assert.ok(inverted.findings.some((f) => f.id === 'RCV-TIMESTAMP-INVERSION'));
});
