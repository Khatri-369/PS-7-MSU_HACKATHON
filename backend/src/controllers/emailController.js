import { AppError } from '../middleware/errorHandler.js';
import { parseRawEmail, scanEmlFile } from '../services/emailParserService.js';
import { listEmailAnalyses } from '../services/supabaseService.js';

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

    res.status(200).json({
      success: true,
      data: result,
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
    const analyses = await listEmailAnalyses();
    res.status(200).json({
      success: true,
      data: analyses,
    });
  } catch (error) {
    next(error);
  }
}
