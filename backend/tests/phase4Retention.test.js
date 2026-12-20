import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  computeRetentionCutoffIso,
  getDataRetentionPolicyDocumentation,
  validateRetentionDays,
} from '../src/services/privacyRetentionService.js';

describe('Phase 4: Privacy & Retention Controls', () => {
  it('accepts only allowed retention windows (30, 90, 180, 365 days)', () => {
    for (const days of [30, 90, 180, 365]) {
      assert.equal(validateRetentionDays(days), days);
      assert.equal(validateRetentionDays(String(days)), days);
    }

    for (const bad of [0, -10, 7, 45, 999, 'abc', null]) {
      assert.throws(() => validateRetentionDays(bad), /Retention window must be one of/);
    }
  });

  it('computes exact UTC retention cutoff timestamps deterministically', () => {
    const fixedNow = Date.parse('2026-12-20T00:00:00.000Z');
    const cutoff30 = computeRetentionCutoffIso(30, fixedNow);
    const cutoff90 = computeRetentionCutoffIso(90, fixedNow);

    assert.equal(cutoff30, '2026-11-20T00:00:00.000Z');
    assert.equal(cutoff90, '2026-09-21T00:00:00.000Z');
  });

  it('documents that raw .eml files, screenshots, and attachments are never retained permanently', () => {
    const policy = getDataRetentionPolicyDocumentation();
    assert.ok(policy.length >= 5);

    const emlRow = policy.find((p) => /raw uploaded \.eml/i.test(p.dataType));
    const shotRow = policy.find((p) => /screenshot/i.test(p.dataType));
    const attRow = policy.find((p) => /attachment/i.test(p.dataType));

    assert.ok(emlRow && /never/i.test(emlRow.retained));
    assert.ok(shotRow && /never/i.test(shotRow.retained));
    assert.ok(attRow && /metadata/i.test(attRow.retained));
  });
});
