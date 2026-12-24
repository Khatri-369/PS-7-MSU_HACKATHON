import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/i;

function resolveParserVersion() {
  try {
    const pkgPath = require.resolve('mailparser/package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    return `mailparser@${pkg.version}`;
  } catch {
    return 'mailparser@unknown';
  }
}

export const PARSER_VERSION = resolveParserVersion();

/**
 * Computes the SHA-256 hex digest of exact raw bytes before any normalization or parsing.
 */
export function computeSha256(buffer) {
  if (!Buffer.isBuffer(buffer)) {
    throw new TypeError('Expected a Buffer to compute SHA-256 hash.');
  }
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

/**
 * Sanitizes an untrusted uploaded filename for metadata display and storage.
 * Never used to construct filesystem paths.
 */
export function sanitizeOriginalFilename(rawName = '') {
  if (!rawName || typeof rawName !== 'string') return 'uploaded.eml';
  const base = path.basename(rawName.replace(/\\/g, '/'));
  const cleaned = base
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/[<>:"/\\|?*]/g, '_')
    .trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') return 'uploaded.eml';
  return cleaned.slice(0, 200);
}

/**
 * Builds the forensic chain-of-custody record for a scan.
 * Explicitly separates original evidence, parsed evidence, derived findings,
 * and AI-generated interpretations.
 */
export function buildChainOfCustody({
  investigationId,
  originalBuffer,
  fileName,
  fileSize,
  uploadTimestamp,
  scanTimestamp,
  parserVersion = PARSER_VERSION,
  aiModel = null,
  urlIntelTimestamp = null,
  analysisStatus = 'completed',
}) {
  const originalFileHash = computeSha256(originalBuffer);
  const actualByteSize = originalBuffer.length;

  return {
    investigationId,
    hashAlgorithm: 'SHA-256',
    originalFileHash,
    fileName: sanitizeOriginalFilename(fileName),
    fileSize: actualByteSize,
    reportedUploadSize: Number.isFinite(Number(fileSize)) ? Number(fileSize) : actualByteSize,
    uploadTimestamp,
    scanTimestamp,
    parserVersion,
    aiModel: aiModel || null,
    urlIntelTimestamp: urlIntelTimestamp || null,
    analysisStatus,
    rawFileRetained: false,
    retentionNote:
      'Original .eml bytes are hashed in memory and deleted from temporary storage immediately after analysis. Raw email files are never permanently stored.',
    integrityDisclaimer:
      'A SHA-256 hash verifies byte-for-byte file integrity relative to the uploaded file. It does NOT prove the email itself is authentic, untampered in transit, or sent by the claimed author.',
    evidenceLayers: {
      originalEvidence: 'Raw uploaded .eml byte stream hashed before BOM stripping or parsing (not retained after scan).',
      parsedEvidence: 'RFC 5322 headers, addresses, URLs, attachment filenames, and body text extracted by mailparser.',
      derivedFindings: 'Deterministic header trust evaluations, URL heuristics, and scoring rules calculated by MailSentinel.',
      aiInterpretations: 'Optional LLM behavioral analysis strictly separated from verified technical facts.',
    },
  };
}

/**
 * Recursively sorts object keys so JSON serialization is deterministic across portals.
 */
export function canonicalizeForHash(value) {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeForHash(item));
  }
  if (value && typeof value === 'object' && !(value instanceof Date)) {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      sorted[key] = canonicalizeForHash(value[key]);
    }
    return sorted;
  }
  return value ?? null;
}

/**
 * Computes a deterministic SHA-256 hex digest of any JSON-serializable payload.
 */
export function computeCanonicalPayloadHash(payload) {
  const canonicalJson = JSON.stringify(canonicalizeForHash(payload));
  return crypto.createHash('sha256').update(canonicalJson, 'utf8').digest('hex');
}

/**
 * Builds the canonical investigation snapshot used when transferring a case
 * across portals (Analyst -> Officer Queue -> Authority Panel).
 */
export function buildPortalIntegritySnapshot(scan = {}, overrides = {}) {
  const merged = { ...scan, ...overrides };
  return {
    investigation_id: merged.investigation_id || '',
    sha256_hash: merged.sha256_hash || null,
    sender: merged.sender || null,
    subject: merged.subject || null,
    risk_score: Number.isFinite(Number(merged.risk_score)) ? Number(merged.risk_score) : 0,
    risk_category: merged.risk_category || 'LOW',
    ai_classification: merged.ai_classification || null,
    reported_note: merged.reported_note || null,
    escalation_reason: merged.escalation_reason || null,
  };
}

/**
 * Verifies a portal handoff snapshot against an expected SHA-256 hex digest.
 */
export function verifyPortalPayloadHash({ snapshot, expectedSha256 }) {
  const normalizedExpected = String(expectedSha256 || '').trim().toLowerCase();
  if (!SHA256_HEX_REGEX.test(normalizedExpected)) {
    return {
      validRequest: false,
      verified: false,
      match: false,
      error: 'Expected SHA-256 hash must be a 64-character hexadecimal string.',
    };
  }

  const computedSha256 = computeCanonicalPayloadHash(snapshot);
  const computedBuf = Buffer.from(computedSha256, 'hex');
  const expectedBuf = Buffer.from(normalizedExpected, 'hex');
  const match =
    computedBuf.length === expectedBuf.length &&
    crypto.timingSafeEqual(computedBuf, expectedBuf);

  return {
    validRequest: true,
    verified: match,
    match,
    algorithm: 'SHA-256',
    computedSha256,
    expectedSha256: normalizedExpected,
    verifiedAt: new Date().toISOString(),
    integrityNote: match
      ? 'Portal handoff SHA-256 verified: investigation details match the sealed record from the previous portal.'
      : 'Portal handoff SHA-256 mismatch: investigation details were modified after the previous portal sealed this case.',
  };
}

/**
 * Verifies an uploaded byte buffer against an expected SHA-256 hex digest using constant-time comparison.
 */
export function verifyEvidenceIntegrity({ buffer, expectedSha256 }) {
  const normalizedExpected = String(expectedSha256 || '').trim().toLowerCase();
  if (!SHA256_HEX_REGEX.test(normalizedExpected)) {
    return {
      validRequest: false,
      error: 'Expected SHA-256 hash must be a 64-character hexadecimal string.',
    };
  }

  const computedSha256 = computeSha256(buffer);
  const computedBuf = Buffer.from(computedSha256, 'hex');
  const expectedBuf = Buffer.from(normalizedExpected, 'hex');
  const match =
    computedBuf.length === expectedBuf.length &&
    crypto.timingSafeEqual(computedBuf, expectedBuf);

  return {
    validRequest: true,
    verified: match,
    match,
    algorithm: 'SHA-256',
    computedSha256,
    expectedSha256: normalizedExpected,
    fileSize: buffer.length,
    verifiedAt: new Date().toISOString(),
    integrityNote: match
      ? 'File bytes match the recorded SHA-256 digest (file integrity confirmed). This does not prove sender authenticity.'
      : 'SHA-256 mismatch detected. The uploaded bytes differ from the recorded evidence hash.',
  };
}
