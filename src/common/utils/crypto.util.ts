import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync } from 'crypto';

export interface EncryptedPayload {
  ivHex: string;
  authTagHex: string;
  encryptedBuffer: Buffer;
}

export function sha256Hex(buffer: Buffer): string {
  return createHash('sha256').update(buffer).digest('hex');
}

function resolveAesKey(): Buffer {
  const envKey = process.env.AES_KEY_HEX;
  if (envKey && envKey.length === 64) {
    return Buffer.from(envKey, 'hex');
  }

  const fallbackSecret = process.env.JWT_SECRET ?? 'soc-fallback-secret';
  return scryptSync(fallbackSecret, 'soc-vault-salt', 32);
}

export function encryptBufferAesGcm(buffer: Buffer): EncryptedPayload {
  const key = resolveAesKey();
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const encryptedBuffer = Buffer.concat([cipher.update(buffer), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    encryptedBuffer,
  };
}

export function decryptStoredAesGcm(payload: Buffer): Buffer {
  const key = resolveAesKey();
  const iv = payload.subarray(0, 12);
  const authTag = payload.subarray(12, 28);
  const encryptedBuffer = payload.subarray(28);
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(encryptedBuffer), decipher.final()]);
}
