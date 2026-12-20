import fs from 'node:fs/promises';
import { AppError } from '../middleware/errorHandler.js';
import { isSupabaseConfigured } from '../config/env.js';
import { analyzeEmailWithAi } from '../services/aiService.js';
import { verifyEvidenceIntegrity } from '../services/chainOfCustodyService.js';
import {
  parseRawEmail,
  scanEmlFile,
  scanPastedEmail,
  scanScreenshotFile,
} from '../services/emailParserService.js';
import {
  getDashboardStats,
  getInvestigationById,
  getInvestigationHashRecord,
  listEmailAnalyses,
  listThreatIntelIocs,
  saveScanToDatabase,
  upsertAnalystNote,
} from '../services/supabaseService.js';

const MAX_RAW_PREVIEW_CHARS = 2 * 1024 * 1024;

export async function analyzeEmailAiEndpoint(req, res, next) {
  try {
    const analysis = await analyzeEmailWithAi(req.body);
    res.status(200).json({
      success: true,
      data: analysis,
    });
  } catch (error) {
    next(error);
  }
}

export async function scanUploadedEmail(req, res, next) {
  const uploadedPath = req.file?.path;
  try {
    if (!req.file) {
      throw new AppError(
        'No .eml file uploaded. Attach a file under the "emailFile" field.',
        400,
        'MISSING_FILE'
      );
    }

    const result = await scanEmlFile(req.file.path, {
      originalName: req.file.originalname,
      size: req.file.size,
      uploadTimestamp: new Date().toISOString(),
    });

    const isDemoScan = String(req.body?.demoMode || '').toLowerCase() === 'true';
    let persistence;
    if (isDemoScan) {
      persistence = {
        persisted: false,
        code: 'DEMO_MODE',
        reason: 'Demo sample scans are kept separate from persisted Supabase investigations.',
      };
    } else if (!req.user?.id) {
      persistence = {
        persisted: false,
        code: 'AUTH_REQUIRED',
        reason:
          'Not saved to Supabase: sign in with a MailSentinel account (or provide a valid Supabase JWT) before scanning.',
      };
    } else {
      try {
        persistence = await saveScanToDatabase(req.user, result);
      } catch (dbErr) {
        console.error(
          `[MailSentinel Persistence Error] Investigation=${result.investigationId} User=${req.user.id}:`,
          dbErr
        );
        persistence = {
          persisted: false,
          code: dbErr.code || 'DB_PERSIST_ERROR',
          reason:
            process.env.NODE_ENV === 'production'
              ? 'Failed to persist scan to Supabase PostgreSQL.'
              : dbErr.message,
        };
      }
    }

    res.status(200).json({
      success: true,
      data: {
        ...result,
        persistence,
      },
    });
  } catch (error) {
    next(error);
  } finally {
    if (uploadedPath) {
      await fs.unlink(uploadedPath).catch(() => {});
    }
  }
}

/**
 * Verifies uploaded .eml file integrity against an expected SHA-256 hash.
 * If investigationId is supplied, strictly enforces authenticated user ownership
 * (never leaks or accesses another user's investigation).
 */
export async function verifyUploadedIntegrity(req, res, next) {
  const uploadedPath = req.file?.path;
  try {
    if (!req.file) {
      throw new AppError(
        'No .eml file uploaded. Attach a file under the "emailFile" field.',
        400,
        'MISSING_FILE'
      );
    }

    const requestedInvestigationId = String(req.body?.investigationId || '').trim();
    let expectedSha256 = String(req.body?.expectedSha256 || '').trim();
    let investigationId = null;

    if (requestedInvestigationId) {
      if (!isSupabaseConfigured()) {
        throw new AppError(
          'Supabase is not configured. Cannot look up stored investigation hashes.',
          503,
          'DATABASE_NOT_CONFIGURED'
        );
      }
      if (!req.user?.id) {
        throw new AppError(
          'Authentication required to verify integrity against a stored investigation.',
          401,
          'UNAUTHORIZED'
        );
      }
      const record = await getInvestigationHashRecord(req.user.id, requestedInvestigationId);
      if (!record.sha256_hash) {
        throw new AppError(
          'Stored investigation does not have a recorded SHA-256 evidence hash.',
          422,
          'HASH_NOT_RECORDED'
        );
      }
      expectedSha256 = record.sha256_hash;
      investigationId = record.investigation_id;
    }

    const buffer = await fs.readFile(req.file.path);
    const verification = verifyEvidenceIntegrity({ buffer, expectedSha256 });
    if (!verification.validRequest) {
      throw new AppError(verification.error, 400, 'INVALID_SHA256');
    }

    res.status(200).json({
      success: true,
      data: {
        investigationId,
        ...verification,
      },
    });
  } catch (error) {
    next(error);
  } finally {
    if (uploadedPath) {
      await fs.unlink(uploadedPath).catch(() => {});
    }
  }
}

/**
 * Verifies uploaded .eml bytes against the SHA-256 hash stored for a user-owned investigation.
 */
export async function verifyInvestigationIntegrity(req, res, next) {
  const uploadedPath = req.file?.path;
  try {
    if (!req.file) {
      throw new AppError(
        'No .eml file uploaded. Attach a file under the "emailFile" field.',
        400,
        'MISSING_FILE'
      );
    }

    const record = await getInvestigationHashRecord(
      req.user.id,
      req.params.investigationId
    );

    if (!record.sha256_hash) {
      throw new AppError(
        'Stored investigation does not have a recorded SHA-256 evidence hash.',
        422,
        'HASH_NOT_RECORDED'
      );
    }

    const buffer = await fs.readFile(req.file.path);
    const verification = verifyEvidenceIntegrity({
      buffer,
      expectedSha256: record.sha256_hash,
    });

    res.status(200).json({
      success: true,
      data: {
        investigationId: record.investigation_id,
        recordedFileName: record.file_name,
        recordedFileSize: record.file_size,
        recordedScannedAt: record.scanned_at,
        ...verification,
      },
    });
  } catch (error) {
    next(error);
  } finally {
    if (uploadedPath) {
      await fs.unlink(uploadedPath).catch(() => {});
    }
  }
}

async function handleScanPersistence(req, result) {
  const isDemoScan = String(req.body?.demoMode || '').toLowerCase() === 'true';
  if (isDemoScan) {
    return {
      persisted: false,
      code: 'DEMO_MODE',
      reason: 'Demo sample scans are kept separate from persisted Supabase investigations.',
    };
  }
  if (!req.user?.id) {
    return {
      persisted: false,
      code: 'AUTH_REQUIRED',
      reason:
        'Not saved to Supabase: sign in with a MailSentinel account (or provide a valid Supabase JWT) before scanning.',
    };
  }
  try {
    return await saveScanToDatabase(req.user, result);
  } catch (dbErr) {
    console.error(
      `[MailSentinel Persistence Error] Investigation=${result.investigationId} User=${req.user.id}:`,
      dbErr
    );
    return {
      persisted: false,
      code: dbErr.code || 'DB_PERSIST_ERROR',
      reason:
        process.env.NODE_ENV === 'production'
          ? 'Failed to persist scan to Supabase PostgreSQL.'
          : dbErr.message,
    };
  }
}

export async function scanPastedTextEmail(req, res, next) {
  try {
    const result = await scanPastedEmail({
      rawText: req.body?.rawText,
      sender: req.body?.sender,
      subject: req.body?.subject,
      replyTo: req.body?.replyTo,
    });
    const persistence = await handleScanPersistence(req, result);
    res.status(200).json({
      success: true,
      data: { ...result, persistence },
    });
  } catch (error) {
    next(error);
  }
}

export async function scanUploadedScreenshot(req, res, next) {
  const uploadedPath = req.file?.path;
  try {
    if (!req.file) {
      throw new AppError(
        'No screenshot image uploaded. Attach a PNG/JPEG/WEBP under the "screenshotFile" field.',
        400,
        'MISSING_FILE'
      );
    }

    const result = await scanScreenshotFile(req.file.path, {
      originalName: req.file.originalname,
      size: req.file.size,
      uploadTimestamp: new Date().toISOString(),
    });
    const persistence = await handleScanPersistence(req, result);
    res.status(200).json({
      success: true,
      data: { ...result, persistence },
    });
  } catch (error) {
    next(error);
  } finally {
    if (uploadedPath) {
      await fs.unlink(uploadedPath).catch(() => {});
    }
  }
}

export async function previewParsedEmail(req, res, next) {
  try {
    const { rawEmail } = req.body;
    if (typeof rawEmail !== 'string' || rawEmail.length > MAX_RAW_PREVIEW_CHARS) {
      throw new AppError(
        'Raw email preview exceeds the 2 MB maximum size.',
        413,
        'PREVIEW_TOO_LARGE'
      );
    }
    const parsedSummary = await parseRawEmail(rawEmail);

    res.status(200).json({
      success: true,
      data: {
        parsed: parsedSummary,
        note: 'Lightweight parse preview only. Use POST /api/emails/scan for full chain-of-custody, header trust, URL intelligence, and threat scoring.',
      },
    });
  } catch (error) {
    next(error);
  }
}

export async function getRecentAnalyses(req, res, next) {
  try {
    const {
      page,
      limit,
      search,
      classification,
      minRiskScore,
      maxRiskScore,
      dateFrom,
      dateTo,
    } = req.query;

    const result = await listEmailAnalyses({
      userId: req.user.id,
      page,
      limit,
      search,
      classification,
      minRiskScore,
      maxRiskScore,
      dateFrom,
      dateTo,
    });

    res.status(200).json({
      success: true,
      data: result,
    });
  } catch (error) {
    next(error);
  }
}

export async function getInvestigationDetail(req, res, next) {
  try {
    const detail = await getInvestigationById(
      req.user.id,
      req.params.investigationId
    );
    res.status(200).json({
      success: true,
      data: detail,
    });
  } catch (error) {
    next(error);
  }
}

export async function getDashboardStatsEndpoint(req, res, next) {
  try {
    const stats = await getDashboardStats(req.user.id);
    res.status(200).json({
      success: true,
      data: stats,
    });
  } catch (error) {
    next(error);
  }
}

export async function getThreatIntelIocsEndpoint(req, res, next) {
  try {
    const data = await listThreatIntelIocs({
      userId: req.user.id,
      search: req.query.search,
      limit: req.query.limit,
    });
    res.status(200).json({
      success: true,
      data,
    });
  } catch (error) {
    next(error);
  }
}

export async function updateInvestigationNote(req, res, next) {
  try {
    const updated = await upsertAnalystNote(
      req.user.id,
      req.params.investigationId,
      req.body,
      null,
      req.user.role
    );
    res.status(200).json({
      success: true,
      data: updated,
    });
  } catch (error) {
    next(error);
  }
}
