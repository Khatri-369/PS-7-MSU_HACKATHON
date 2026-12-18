import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { simpleParser } from 'mailparser';
import { AppError } from '../middleware/errorHandler.js';
import { analyzeEmailWithAiSafe } from './aiService.js';
import { analyzeEmailHeaders } from './headerForensicsService.js';
import { calculateThreatScore } from './threatScoringService.js';
import { analyzeUrls } from './urlThreatService.js';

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
  for (const line of lines) {
    if (line.trim() === '') break;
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
  try {
    let buffer = await fs.readFile(filePath);
    if (
      buffer.length >= 3 &&
      buffer[0] === 0xef &&
      buffer[1] === 0xbb &&
      buffer[2] === 0xbf
    ) {
      buffer = buffer.subarray(3);
    }
    validateEmlBuffer(buffer);

    const parsed = await simpleParser(buffer);

    const receivedHeaders = (parsed.headerLines || [])
      .filter((h) => h.key?.toLowerCase() === 'received')
      .map((h) => h.line.replace(/^received:\s*/i, '').trim());

    const attachmentFilenames = (parsed.attachments || []).map(
      (att, idx) => att.filename || `unnamed-attachment-${idx + 1}`
    );

    const htmlBody = typeof parsed.html === 'string' ? parsed.html : '';
    const textBody = parsed.text || '';
    const urls = extractUrls(textBody, htmlBody);
    const headerForensics = analyzeEmailHeaders(parsed);
    const urlIntelligence = await analyzeUrls(urls);

    const scannedAt = new Date().toISOString();
    const dateStamp = scannedAt.slice(0, 10).replace(/-/g, '');
    const investigationId = `MS-INV-${dateStamp}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;

    const baseResult = {
      investigationId,
      scannedAt,
      fileName: fileMeta.originalName || 'uploaded.eml',
      fileSize: fileMeta.size ?? buffer.length,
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
    };

    const aiAnalysis = await analyzeEmailWithAiSafe(baseResult);
    const threatScore = calculateThreatScore({
      ...baseResult,
      aiAnalysis,
    });

    return {
      ...baseResult,
      aiAnalysis,
      threatScore,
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
