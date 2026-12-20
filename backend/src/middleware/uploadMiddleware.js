import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import multer from 'multer';
import { AppError } from './errorHandler.js';

export const MAX_EML_FILE_SIZE_BYTES = 5 * 1024 * 1024; // 5 MB

const TEMP_UPLOAD_DIR = path.join(os.tmpdir(), 'mailsentinel-uploads');
fs.mkdirSync(TEMP_UPLOAD_DIR, { recursive: true });

const ALLOWED_MIME_TYPES = new Set([
  'message/rfc822',
  'application/eml',
  'application/octet-stream',
  'text/plain',
  '',
]);

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    cb(null, TEMP_UPLOAD_DIR);
  },
  filename: (_req, _file, cb) => {
    cb(null, `${crypto.randomUUID()}.eml`);
  },
});

const upload = multer({
  storage,
  limits: {
    fileSize: MAX_EML_FILE_SIZE_BYTES,
    files: 1,
  },
  fileFilter: (_req, file, cb) => {
    const originalName = String(file.originalname || '');
    if (!originalName || originalName.includes('\0') || originalName.includes('..')) {
      return cb(
        new AppError(
          'Invalid uploaded filename.',
          400,
          'INVALID_FILENAME'
        )
      );
    }

    const baseName = path.basename(originalName.replace(/\\/g, '/'));
    const ext = path.extname(baseName).toLowerCase();
    if (ext !== '.eml') {
      return cb(
        new AppError(
          'Invalid file extension. Only .eml files are supported.',
          400,
          'INVALID_FILE_EXTENSION'
        )
      );
    }

    const mime = (file.mimetype || '').toLowerCase();
    if (!ALLOWED_MIME_TYPES.has(mime)) {
      return cb(
        new AppError(
          `Unsupported file MIME type (${mime}). Please upload a valid .eml file.`,
          400,
          'INVALID_MIME_TYPE'
        )
      );
    }

    return cb(null, true);
  },
});

export function uploadEmlMiddleware(req, res, next) {
  upload.single('emailFile')(req, res, (err) => {
    if (!err) {
      return next();
    }

    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        return next(
          new AppError(
            'File exceeds the 5 MB maximum upload limit.',
            413,
            'FILE_TOO_LARGE'
          )
        );
      }
      return next(
        new AppError(`Upload error: ${err.message}`, 400, 'UPLOAD_ERROR')
      );
    }

    return next(err);
  });
}

const ALLOWED_IMAGE_MIME_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/webp',
]);

const ALLOWED_IMAGE_EXTENSIONS = new Set(['.png', '.jpg', '.jpeg', '.webp']);

const screenshotStorage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    cb(null, TEMP_UPLOAD_DIR);
  },
  filename: (_req, file, cb) => {
    const ext = path.extname(path.basename((file.originalname || '').replace(/\\/g, '/'))).toLowerCase();
    const safeExt = ALLOWED_IMAGE_EXTENSIONS.has(ext) ? ext : '.img';
    cb(null, `${crypto.randomUUID()}${safeExt}`);
  },
});

const uploadScreenshot = multer({
  storage: screenshotStorage,
  limits: {
    fileSize: MAX_EML_FILE_SIZE_BYTES,
    files: 1,
  },
  fileFilter: (_req, file, cb) => {
    const originalName = String(file.originalname || '');
    if (!originalName || originalName.includes('\0') || originalName.includes('..')) {
      return cb(new AppError('Invalid uploaded filename.', 400, 'INVALID_FILENAME'));
    }
    const baseName = path.basename(originalName.replace(/\\/g, '/'));
    const ext = path.extname(baseName).toLowerCase();
    if (!ALLOWED_IMAGE_EXTENSIONS.has(ext)) {
      return cb(
        new AppError(
          'Invalid screenshot extension. Only PNG, JPG, JPEG, and WEBP images are supported.',
          400,
          'INVALID_IMAGE_EXTENSION'
        )
      );
    }
    const mime = (file.mimetype || '').toLowerCase();
    if (!ALLOWED_IMAGE_MIME_TYPES.has(mime)) {
      return cb(
        new AppError(
          `Unsupported image MIME type (${mime}). Use PNG, JPEG, or WEBP.`,
          400,
          'INVALID_IMAGE_MIME'
        )
      );
    }
    return cb(null, true);
  },
});

export function uploadScreenshotMiddleware(req, res, next) {
  uploadScreenshot.single('screenshotFile')(req, res, (err) => {
    if (!err) return next();
    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        return next(new AppError('Screenshot exceeds the 5 MB maximum upload limit.', 413, 'FILE_TOO_LARGE'));
      }
      return next(new AppError(`Upload error: ${err.message}`, 400, 'UPLOAD_ERROR'));
    }
    return next(err);
  });
}
