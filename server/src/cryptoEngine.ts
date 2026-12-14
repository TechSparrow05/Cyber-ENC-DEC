import crypto from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';

function loadMasterKey(): Buffer {
  const envKey = process.env.MASTER_KEY?.trim();
  if (envKey) {
    if (/^[0-9a-fA-F]{64}$/.test(envKey)) {
      return Buffer.from(envKey, 'hex');
    }
    return crypto.createHash('sha256').update(envKey).digest();
  }
  return crypto.randomBytes(32);
}

const MASTER_KEY = loadMasterKey();

export interface EncryptResult {
  ciphertext: string;
  iv: string;
  authTag: string;
  sha256: string;
  entropy: number;
  algorithm: 'AES-256-GCM';
  keySize: 256;
}

export function calculateShannonEntropy(buffer: Buffer): number {
  if (buffer.length === 0) return 0;
  const freq = new Array<number>(256).fill(0);
  for (let i = 0; i < buffer.length; i++) {
    freq[buffer[i]]++;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (freq[i] > 0) {
      const p = freq[i] / buffer.length;
      entropy -= p * Math.log2(p);
    }
  }
  return Number(entropy.toFixed(3));
}

export function encryptPayload(text: string): EncryptResult {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', MASTER_KEY, iv);

  const encrypted = Buffer.concat([
    cipher.update(text, 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();
  const sha256 = crypto.createHash('sha256').update(text, 'utf8').digest('hex');

  return {
    ciphertext: encrypted.toString('hex'),
    iv: iv.toString('hex'),
    authTag: authTag.toString('hex'),
    sha256,
    entropy: calculateShannonEntropy(encrypted),
    algorithm: 'AES-256-GCM',
    keySize: 256,
  };
}

export function decryptPayload(
  ciphertextHex: string,
  ivHex: string,
  authTagHex: string
): { plaintext: string } {
  if (
    !/^[0-9a-fA-F]+$/.test(ciphertextHex) ||
    ciphertextHex.length % 2 !== 0
  ) {
    throw new Error(
      'AES-256-GCM integrity error: ciphertext must be valid even-length hex.'
    );
  }
  if (!/^[0-9a-fA-F]{24}$/.test(ivHex)) {
    throw new Error(
      'AES-256-GCM integrity error: IV must be a 12-byte (24-hex) value.'
    );
  }
  if (!/^[0-9a-fA-F]{32}$/.test(authTagHex)) {
    throw new Error(
      'AES-256-GCM integrity error: authTag must be a 16-byte (32-hex) value.'
    );
  }

  try {
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    const ciphertext = Buffer.from(ciphertextHex, 'hex');

    const decipher = crypto.createDecipheriv('aes-256-gcm', MASTER_KEY, iv);
    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([
      decipher.update(ciphertext),
      decipher.final(),
    ]);

    return { plaintext: decrypted.toString('utf8') };
  } catch {
    throw new Error(
      'AES-256-GCM authentication failed: ciphertext or authTag has been tampered.'
    );
  }
}

export function signHmacSha256(sha256: string): string {
  return crypto
    .createHmac('sha256', MASTER_KEY)
    .update(sha256.toLowerCase(), 'utf8')
    .digest('hex');
}

export function verifyHmacSha256(sha256: string, signature: string): boolean {
  if (!/^[0-9a-fA-F]{64}$/.test(signature)) {
    return false;
  }
  const expectedHex = signHmacSha256(sha256);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const providedBuf = Buffer.from(signature, 'hex');
  if (expectedBuf.length !== providedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuf, providedBuf);
}

export async function mintTestJwt(): Promise<{
  token: string;
  expiresIn: number;
}> {
  const expiresIn = 600;
  const token = await new SignJWT({
    role: 'sandbox_verifier',
    scope: 'sec_arch:sandbox',
  })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setSubject('sandbox-client')
    .setIssuer('cyber-enc-dec-gateway')
    .setIssuedAt()
    .setExpirationTime(`${expiresIn}s`)
    .sign(MASTER_KEY);

  return { token, expiresIn };
}

export async function verifyTestJwt(
  token: string
): Promise<{ sub: string; email?: string }> {
  const { payload } = await jwtVerify(token, MASTER_KEY, {
    issuer: 'cyber-enc-dec-gateway',
  });
  return {
    sub: String(payload.sub || 'sandbox-client'),
  };
}
