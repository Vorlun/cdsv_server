import { UnprocessableEntityException } from '@nestjs/common';
import { extname } from 'path';

const ALLOWED_EXTENSIONS = new Set([
  '.csv',
  '.json',
  '.txt',
  '.pdf',
  '.zip',
  '.doc',
  '.docx',
  '.docm',
  '.xls',
  '.xlsm',
  '.exe',
  '.bat',
  '.cmd',
  '.ps1',
]);
const ALLOWED_MIMES = new Set([
  'text/csv',
  'application/json',
  'text/plain',
  'application/octet-stream',
  'application/pdf',
  'application/zip',
  'application/x-zip-compressed',
  'application/x-msdownload',
  'application/x-msdos-program',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/msword',
  'application/vnd.ms-excel',
  'application/vnd.ms-excel.sheet.macroEnabled.12',
  'application/vnd.ms-word.document.macroEnabled.12',
  'text/x-shellscript',
]);
const MAX_UPLOAD_SIZE = 10 * 1024 * 1024;

export function sanitizeUploadFilename(rawName: string): string {
  const withoutPaths = String(rawName ?? '').replace(/^.*[\\/]/, '').trim();
  const sanitized = withoutPaths.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 180);
  return sanitized || 'unnamed.txt';
}

export function validateUploadFile(file?: Express.Multer.File): void {
  if (!file) {
    throw new UnprocessableEntityException('File is required');
  }

  if (!file.originalname?.trim()) {
    throw new UnprocessableEntityException('File name is required');
  }

  if (file.size <= 0) {
    throw new UnprocessableEntityException('Empty files are not allowed');
  }

  if (file.size > MAX_UPLOAD_SIZE) {
    throw new UnprocessableEntityException('File exceeds 10MB size limit');
  }

  const extension = extname(sanitizeUploadFilename(file.originalname)).toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(extension)) {
    throw new UnprocessableEntityException('Unsupported file extension');
  }

  if (!ALLOWED_MIMES.has(file.mimetype)) {
    throw new UnprocessableEntityException('Unsupported file type');
  }
}
