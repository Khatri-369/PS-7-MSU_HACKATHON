import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { simpleParser } from 'mailparser';
import env from '../config/env.js';
import { AppError } from '../middleware/errorHandler.js';
import {
  analyzeEmailWithAiSafe,
  analyzeScreenshotWithAiSafe,
} from './aiService.js';
import {
  buildChainOfCustody,
  PARSER_VERSION,
  sanitizeOriginalFilename,
} from './chainOfCustodyService.js';
import { analyzeEmailHeaders } from './headerForensicsService.js';
import { analyzeReceivedIps } from './ipIntelService.js';
import { lookupDomainIntelligence } from './domainIntelService.js';
import { buildInvestigationTimeline } from './timelineService.js';
import { calculateThreatScore } from './threatScoringService.js';
import { analyzeUrls } from './urlThreatService.js';

const MAX_EML_BYTES = 5 * 1024 * 1024; // 5 MB defense-in-depth cap

const BINARY_SIGNATURES = [
  Buffer.from([0x4d, 0x5a]), // PE/EXE (MZ)
  Buffer.from([0x7f, 0x45, 0x4c, 0x46]), // ELF
  Buffer.from([0x50, 0x4b, 0x03, 0x04]), // ZIP / Office
  Buffer.from('%PDF-'), // PDF
  Buffer.from([0x89, 0x50, 0x4e, 0x47]), // PNG
  Buffer.from([0xff, 0xd8, 0xff]), // JPEG
];

const RFC5322_HEADER_PATTERN =
  /^(from|to|subject|date|received|message-id|mime-version|return-path|reply-to|content-type):\s*/im;

async function withTimeout(promise, timeoutMs, code = 'PROCESSING_TIMEOUT', message = 'Operation timed out.') {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          reject(new AppError(message, 504, code));
        }, timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function stripLeadingBlankLines(buffer) {
  let offset = 0;
  while (offset < buffer.length) {
    let lineEnd = offset;
    while (lineEnd < buffer.length && buffer[lineEnd] !== 0x0a) {
      lineEnd += 1;
    }
    const lineBytes = buffer.subarray(offset, lineEnd);
    const isBlank = lineBytes.every(
      (b) => b === 0x0d || b === 0x20 || b === 0x09
    );
    if (!isBlank) break;
    offset = lineEnd < buffer.length ? lineEnd + 1 : lineEnd;
  }
  return offset > 0 ? buffer.subarray(offset) : buffer;
}

/**
 * Validates that an uploaded buffer is a text-based RFC 5322 email
 * rather than a renamed binary or arbitrary non-email file.
 */
export function validateEmlBuffer(buffer) {
  if (!buffer || buffer.length === 0) {
    throw new AppError('Uploaded .eml file is empty.', 400, 'EMPTY_EMAIL_FILE');
  }

  for (const sig of BINARY_SIGNATURES) {
    if (buffer.subarray(0, sig.length).equals(sig)) {
      throw new AppError(
        'File content does not match a valid .eml email (binary signature detected).',
        400,
        'INVALID_EMAIL_CONTENT'
      );
    }
  }

  const sample = buffer.subarray(0, Math.min(buffer.length, 4096));
  if (sample.includes(0x00)) {
    throw new AppError(
      'File appears to contain binary data rather than RFC 5322 email text.',
      400,
      'BINARY_CONTENT_REJECTED'
    );
  }

  const headerText = sample.toString('utf8');
  const lines = headerText.split(/\r?\n/);
  let headerMatches = 0;
  let sawContent = false;
  for (const line of lines) {
    if (line.trim() === '') {
      if (sawContent) break;
      continue;
    }
    sawContent = true;
    if (RFC5322_HEADER_PATTERN.test(line)) {
      headerMatches += 1;
    }
  }

  if (headerMatches < 2) {
    throw new AppError(
      'File does not contain valid RFC 5322 email headers (e.g., From, Subject, Date, Received).',
      400,
      'INVALID_EMAIL_FORMAT'
    );
  }
}

/**
 * Extracts and deduplicates http/https URLs from plain text and HTML bodies.
 */
export function extractUrls(text = '', html = '') {
  const combined = `${text || ''}\n${typeof html === 'string' ? html : ''}`;
  const urlRegex = /https?:\/\/[^\s<>"'`)\]]+/gi;
  const matches = combined.match(urlRegex) || [];

  const cleaned = matches.map((u) => u.replace(/[.,;:!?]+$/, ''));
  return [...new Set(cleaned)];
}

/**
 * Parses a raw RFC 5322 email string or Buffer into a lightweight summary.
 */
export async function parseRawEmail(rawEmail) {
  if (!rawEmail) {
    throw new AppError('Raw email content is required for parsing.', 400, 'EMPTY_EMAIL');
  }

  try {
    const parsed = await simpleParser(rawEmail);
    return {
      subject: parsed.subject || '(No Subject)',
      from: parsed.from?.text || '',
      to: parsed.to?.text || '',
      date: parsed.date || null,
      messageId: parsed.messageId || '',
      text: parsed.text || '',
      html: parsed.html || '',
      headersCount: parsed.headerLines?.length || 0,
      attachmentsCount: parsed.attachments?.length || 0,
    };
  } catch (error) {
    throw new AppError(
      `Failed to parse email content: ${error.message}`,
      422,
      'EMAIL_PARSE_ERROR'
    );
  }
}

/**
 * Safely reads, validates, and parses a temporary .eml file, then deletes it.
 * Attachments are never written to disk or executed.
 */
export async function scanEmlFile(filePath, fileMeta = {}) {
  const uploadTimestamp = fileMeta.uploadTimestamp || new Date().toISOString();
  const timeoutMs = fileMeta.timeoutMs || env.security.scanTimeoutMs || 25000;

  try {
    const originalBuffer = await fs.readFile(filePath);
    if (originalBuffer.length > MAX_EML_BYTES) {
      throw new AppError(
        'File exceeds the 5 MB maximum upload limit.',
        413,
        'FILE_TOO_LARGE'
      );
    }

    // Prepare buffer copy for validation & parsing (UTF-8 BOM and leading blank lines
    // stripped ONLY on the parse copy, never before computing the Chain of Custody
    // SHA-256 hash of originalBuffer).
    let parseBuffer = originalBuffer;
    if (
      parseBuffer.length >= 3 &&
      parseBuffer[0] === 0xef &&
      parseBuffer[1] === 0xbb &&
      parseBuffer[2] === 0xbf
    ) {
      parseBuffer = parseBuffer.subarray(3);
    }
    parseBuffer = stripLeadingBlankLines(parseBuffer);
    validateEmlBuffer(parseBuffer);

    const parsed = await withTimeout(
      simpleParser(parseBuffer),
      timeoutMs,
      'EMAIL_PARSE_TIMEOUT',
      'Email parsing exceeded the allowed processing timeout.'
    );

    const receivedHeaders = (parsed.headerLines || [])
      .filter((h) => h.key?.toLowerCase() === 'received')
      .map((h) => h.line.replace(/^received:\s*/i, '').trim());

    const attachmentFilenames = (parsed.attachments || []).map(
      (att, idx) => sanitizeOriginalFilename(att.filename || `unnamed-attachment-${idx + 1}`)
    );

    const htmlBody = typeof parsed.html === 'string' ? parsed.html : '';
    const textBody = parsed.text || '';
    const urls = extractUrls(textBody, htmlBody);
    const headerForensics = analyzeEmailHeaders(parsed);
    const urlIntelTimestamp = urls.length > 0 ? new Date().toISOString() : null;
    const [urlIntelligence, ipIntelligence, domainIntelligence] = await Promise.all([
      analyzeUrls(urls),
      analyzeReceivedIps(headerForensics.extracted.receivedChain || []),
      lookupDomainIntelligence(headerForensics.extracted.senderDomain || ''),
    ]);
    headerForensics.extracted.receivedChain = ipIntelligence.enrichedChain;

    const scannedAt = new Date().toISOString();
    const dateStamp = scannedAt.slice(0, 10).replace(/-/g, '');
    const investigationId = `MS-INV-${dateStamp}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
    const safeFileName = sanitizeOriginalFilename(fileMeta.originalName || 'uploaded.eml');

    const baseResult = {
      investigationId,
      scannedAt,
      fileName: safeFileName,
      fileSize: originalBuffer.length,
      sender: parsed.from?.text || '',
      recipient: parsed.to?.text || '',
      subject: parsed.subject || '(No Subject)',
      date: parsed.date ? parsed.date.toISOString() : null,
      replyTo: parsed.replyTo?.text || '',
      body: textBody,
      htmlBody,
      urls,
      attachmentFilenames,
      messageId: parsed.messageId || '',
      receivedHeaders,
      headerForensics,
      urlIntelligence,
      ipIntelligence: {
        lookupTimestamp: ipIntelligence.lookupTimestamp,
        summary: ipIntelligence.summary,
        disclaimer: ipIntelligence.disclaimer,
        results: ipIntelligence.results,
      },
      domainIntelligence,
    };

    const aiAnalysis = await analyzeEmailWithAiSafe(baseResult);
    const threatScore = calculateThreatScore({
      ...baseResult,
      aiAnalysis,
    });

    const chainOfCustody = buildChainOfCustody({
      investigationId,
      originalBuffer,
      fileName: safeFileName,
      fileSize: fileMeta.size ?? originalBuffer.length,
      uploadTimestamp,
      scanTimestamp: scannedAt,
      parserVersion: PARSER_VERSION,
      aiModel: aiAnalysis?.status === 'completed' ? aiAnalysis.model : null,
      urlIntelTimestamp,
      analysisStatus: 'completed',
    });

    const timeline = buildInvestigationTimeline({
      ...baseResult,
      aiAnalysis,
      threatScore,
      chainOfCustody,
    });

    return {
      ...baseResult,
      aiAnalysis,
      threatScore,
      chainOfCustody,
      timeline,
    };
  } catch (error) {
    if (error instanceof AppError) {
      throw error;
    }
    throw new AppError(
      `Failed to parse .eml file: ${error.message}`,
      422,
      'EMAIL_PARSE_ERROR'
    );
  } finally {
    await fs.unlink(filePath).catch(() => {});
  }
}

function detectImageMimeType(buffer) {
  if (!buffer || buffer.length < 12) return null;
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47
  ) {
    return 'image/png';
  }
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return 'image/jpeg';
  }
  if (
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'image/webp';
  }
  return null;
}

function hasRfc5322Headers(text = '') {
  const lines = String(text).split(/\r?\n/);
  let matches = 0;
  let sawContent = false;
  for (const line of lines) {
    if (line.trim() === '') {
      if (sawContent) break;
      continue;
    }
    sawContent = true;
    if (RFC5322_HEADER_PATTERN.test(line)) matches += 1;
  }
  return matches >= 2;
}

/**
 * Scans pasted email text (either full raw RFC 5322 email source OR plain body + optional metadata).
 * Computes SHA-256 over the exact pasted UTF-8 bytes and never fabricates missing headers.
 */
export async function scanPastedEmail({
  rawText = '',
  sender = '',
  subject = '',
  replyTo = '',
} = {}) {
  const uploadTimestamp = new Date().toISOString();
  const textString = String(rawText || '');
  if (!textString.trim()) {
    throw new AppError('Please paste email text or headers to analyze.', 400, 'EMPTY_EMAIL_TEXT');
  }

  const originalBuffer = Buffer.from(textString, 'utf8');
  if (originalBuffer.length > 2 * 1024 * 1024) {
    throw new AppError('Pasted email text exceeds the 2 MB limit.', 413, 'TEXT_TOO_LARGE');
  }

  const trimmedForParse = stripLeadingBlankLines(originalBuffer);
  const fullHeadersPresent = hasRfc5322Headers(trimmedForParse.toString('utf8'));

  let parsed = { headerLines: [], attachments: [] };
  let textBody = textString;
  let htmlBody = '';
  let resolvedSender = String(sender || '').trim();
  let resolvedRecipient = '';
  let resolvedReplyTo = String(replyTo || '').trim();
  let resolvedSubject = String(subject || '').trim() || '(Pasted Email)';
  let resolvedDate = null;
  let resolvedMessageId = '';
  let receivedHeaders = [];
  let attachmentFilenames = [];

  if (fullHeadersPresent) {
    parsed = await withTimeout(
      simpleParser(trimmedForParse),
      env.security.scanTimeoutMs || 25000,
      'EMAIL_PARSE_TIMEOUT',
      'Email parsing exceeded the allowed processing timeout.'
    );
    receivedHeaders = (parsed.headerLines || [])
      .filter((h) => h.key?.toLowerCase() === 'received')
      .map((h) => h.line.replace(/^received:\s*/i, '').trim());
    attachmentFilenames = (parsed.attachments || []).map(
      (att, idx) => sanitizeOriginalFilename(att.filename || `unnamed-attachment-${idx + 1}`)
    );
    htmlBody = typeof parsed.html === 'string' ? parsed.html : '';
    textBody = parsed.text || textString;
    resolvedSender = parsed.from?.text || resolvedSender;
    resolvedRecipient = parsed.to?.text || '';
    resolvedReplyTo = parsed.replyTo?.text || resolvedReplyTo;
    resolvedSubject = parsed.subject || resolvedSubject;
    resolvedDate = parsed.date ? parsed.date.toISOString() : null;
    resolvedMessageId = parsed.messageId || '';
  } else {
    // Build synthetic headerLines ONLY from fields explicitly provided by user (never fabricate auth/Received).
    const headerLines = [];
    if (resolvedSender) headerLines.push({ key: 'from', line: `From: ${resolvedSender}` });
    if (resolvedReplyTo) headerLines.push({ key: 'reply-to', line: `Reply-To: ${resolvedReplyTo}` });
    if (resolvedSubject) headerLines.push({ key: 'subject', line: `Subject: ${resolvedSubject}` });
    parsed = {
      from: resolvedSender ? { text: resolvedSender } : undefined,
      replyTo: resolvedReplyTo ? { text: resolvedReplyTo } : undefined,
      subject: resolvedSubject,
      headerLines,
    };
  }

  const urls = extractUrls(textBody, htmlBody);
  const headerForensics = analyzeEmailHeaders(parsed);
  if (!fullHeadersPresent) {
    headerForensics.summary.epistemicNote =
      'Input mode: pasted plain text without full RFC 5322 email headers. SPF/DKIM/DMARC and SMTP relay hops are unavailable (marked UNKNOWN/NONE, never FAIL).';
  }

  const urlIntelTimestamp = urls.length > 0 ? new Date().toISOString() : null;
  const [urlIntelligence, ipIntelligence, domainIntelligence] = await Promise.all([
    analyzeUrls(urls),
    analyzeReceivedIps(headerForensics.extracted.receivedChain || []),
    lookupDomainIntelligence(headerForensics.extracted.senderDomain || ''),
  ]);
  headerForensics.extracted.receivedChain = ipIntelligence.enrichedChain;

  const scannedAt = new Date().toISOString();
  const dateStamp = scannedAt.slice(0, 10).replace(/-/g, '');
  const investigationId = `MS-INV-${dateStamp}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;

  const baseResult = {
    investigationId,
    inputMode: fullHeadersPresent ? 'pasted-raw-eml' : 'pasted-text',
    scannedAt,
    fileName: fullHeadersPresent ? 'pasted-raw-email.eml' : 'pasted-email-text.txt',
    fileSize: originalBuffer.length,
    sender: resolvedSender,
    recipient: resolvedRecipient,
    subject: resolvedSubject,
    date: resolvedDate,
    replyTo: resolvedReplyTo,
    body: textBody,
    htmlBody,
    urls,
    attachmentFilenames,
    messageId: resolvedMessageId,
    receivedHeaders,
    headerForensics,
    urlIntelligence,
    ipIntelligence: {
      lookupTimestamp: ipIntelligence.lookupTimestamp,
      summary: ipIntelligence.summary,
      disclaimer: ipIntelligence.disclaimer,
      results: ipIntelligence.results,
    },
    domainIntelligence,
  };

  const aiAnalysis = await analyzeEmailWithAiSafe(baseResult);
  const threatScore = calculateThreatScore({
    ...baseResult,
    aiAnalysis,
  });

  const chainOfCustody = buildChainOfCustody({
    investigationId,
    originalBuffer,
    fileName: baseResult.fileName,
    fileSize: originalBuffer.length,
    uploadTimestamp,
    scanTimestamp: scannedAt,
    parserVersion: fullHeadersPresent ? PARSER_VERSION : 'text-input-v1',
    aiModel: aiAnalysis?.status === 'completed' ? aiAnalysis.model : null,
    urlIntelTimestamp,
    analysisStatus: 'completed',
  });

  const timeline = buildInvestigationTimeline({
    ...baseResult,
    aiAnalysis,
    threatScore,
    chainOfCustody,
  });

  return {
    ...baseResult,
    aiAnalysis,
    threatScore,
    chainOfCustody,
    timeline,
  };
}

/**
 * Safely validates, hashes, analyzes an uploaded email screenshot via Gemini Vision,
 * checks any extracted URLs via URLhaus, and deletes the temp file immediately.
 */
export async function scanScreenshotFile(filePath, fileMeta = {}) {
  const uploadTimestamp = fileMeta.uploadTimestamp || new Date().toISOString();

  try {
    const originalBuffer = await fs.readFile(filePath);
    if (originalBuffer.length === 0) {
      throw new AppError('Uploaded screenshot file is empty.', 400, 'EMPTY_IMAGE_FILE');
    }
    if (originalBuffer.length > MAX_EML_BYTES) {
      throw new AppError('Screenshot exceeds the 5 MB maximum upload limit.', 413, 'FILE_TOO_LARGE');
    }

    const detectedMime = detectImageMimeType(originalBuffer);
    if (!detectedMime) {
      throw new AppError(
        'File content does not match a valid PNG, JPEG, or WEBP image signature.',
        400,
        'INVALID_IMAGE_CONTENT'
      );
    }

    const aiAnalysis = await analyzeScreenshotWithAiSafe({
      imageBuffer: originalBuffer,
      mimeType: detectedMime,
    });

    const extractedSender = aiAnalysis.result?.extracted_sender || '';
    const extractedSubject = aiAnalysis.result?.extracted_subject || '(Email Screenshot)';
    const extractedBody = aiAnalysis.result?.extracted_body || '';
    const extractedUrls = [
      ...new Set([
        ...(aiAnalysis.result?.extracted_urls || []),
        ...extractUrls(extractedBody, ''),
      ]),
    ];

    const headerLines = [];
    if (extractedSender) headerLines.push({ key: 'from', line: `From: ${extractedSender}` });
    if (extractedSubject) headerLines.push({ key: 'subject', line: `Subject: ${extractedSubject}` });

    const headerForensics = analyzeEmailHeaders({
      from: extractedSender ? { text: extractedSender } : undefined,
      subject: extractedSubject,
      headerLines,
    });
    headerForensics.summary.epistemicNote =
      'Input mode: email screenshot. Cryptographic SPF/DKIM/DMARC records, full Reply-To, and SMTP Received relay hops cannot be verified from an image. Upload the original .eml file for full header forensics.';

    const urlIntelTimestamp = extractedUrls.length > 0 ? new Date().toISOString() : null;
    const urlIntelligence = await analyzeUrls(extractedUrls);

    const scannedAt = new Date().toISOString();
    const dateStamp = scannedAt.slice(0, 10).replace(/-/g, '');
    const investigationId = `MS-INV-${dateStamp}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
    const safeFileName = sanitizeOriginalFilename(fileMeta.originalName || 'screenshot.png');

    const baseResult = {
      investigationId,
      inputMode: 'screenshot',
      scannedAt,
      fileName: safeFileName,
      fileSize: originalBuffer.length,
      sender: extractedSender,
      recipient: '',
      subject: extractedSubject,
      date: null,
      replyTo: '',
      body: extractedBody || (aiAnalysis.result?.summary || ''),
      htmlBody: '',
      urls: extractedUrls,
      attachmentFilenames: [],
      messageId: '',
      receivedHeaders: [],
      headerForensics,
      urlIntelligence,
      screenshotMeta: {
        mimeType: detectedMime,
        fileSize: originalBuffer.length,
        retained: false,
      },
    };

    const threatScore = calculateThreatScore({
      ...baseResult,
      aiAnalysis,
    });

    const chainOfCustody = buildChainOfCustody({
      investigationId,
      originalBuffer,
      fileName: safeFileName,
      fileSize: fileMeta.size ?? originalBuffer.length,
      uploadTimestamp,
      scanTimestamp: scannedAt,
      parserVersion: `gemini-vision:${aiAnalysis.model || 'unknown'}`,
      aiModel: aiAnalysis?.status === 'completed' ? aiAnalysis.model : null,
      urlIntelTimestamp,
      analysisStatus: aiAnalysis?.status === 'completed' ? 'completed' : 'partial-ai-unavailable',
    });

    const timeline = buildInvestigationTimeline({
      ...baseResult,
      aiAnalysis,
      threatScore,
      chainOfCustody,
    });

    return {
      ...baseResult,
      aiAnalysis,
      threatScore,
      chainOfCustody,
      timeline,
    };
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw new AppError(`Failed to analyze screenshot: ${error.message}`, 422, 'SCREENSHOT_SCAN_ERROR');
  } finally {
    await fs.unlink(filePath).catch(() => {});
  }
}
