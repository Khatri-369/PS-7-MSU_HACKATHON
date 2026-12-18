import { AppError } from '../middleware/errorHandler.js';
import { analyzeEmailWithAi } from '../services/aiService.js';
import { parseRawEmail, scanEmlFile } from '../services/emailParserService.js';
import {
  getInvestigationById,
  listEmailAnalyses,
  saveScanToDatabase,
  upsertAnalystNote,
} from '../services/supabaseService.js';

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
    });

    let persistence = { persisted: false };
    if (req.user?.id) {
      try {
        persistence = await saveScanToDatabase(req.user, result);
      } catch (dbErr) {
        persistence = { persisted: false, reason: dbErr.message };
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
  }
}

export async function previewParsedEmail(req, res, next) {
  try {
    const { rawEmail } = req.body;
    const parsedSummary = await parseRawEmail(rawEmail);

    res.status(200).json({
      success: true,
      data: {
        parsed: parsedSummary,
        note: 'Full AI threat scoring, header forensics, and geolocation tracing will be added in upcoming modules.',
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

export async function updateInvestigationNote(req, res, next) {
  try {
    const updated = await upsertAnalystNote(
      req.user.id,
      req.params.investigationId,
      req.body
    );
    res.status(200).json({
      success: true,
      data: updated,
    });
  } catch (error) {
    next(error);
  }
}
