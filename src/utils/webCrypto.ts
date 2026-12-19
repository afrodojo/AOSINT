/**
 * Edge-native Web Standard cryptography and encoding utilities.
 * Compatible with Cloudflare Workers, browsers, and Node 20+ with zero Node-only imports.
 */

const textEncoder = new TextEncoder();

export function randomUUID(): string {
  return globalThis.crypto.randomUUID();
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function encodeBase64Utf8(value: string): string {
  return bytesToBase64(textEncoder.encode(value));
}

export function randomBase64Url(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signature = await globalThis.crypto.subtle.sign('HMAC', key, textEncoder.encode(message));
  return bytesToHex(new Uint8Array(signature));
}

/**
 * Constant-time string comparison for fixed-length hex digests.
 */
export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function generateApiKey(envMode: 'live' | 'test' = 'live'): {
  rawKey: string;
  keyPrefix: string;
} {
  const token = randomBase64Url(32);
  const rawKey = `aosint_${envMode}_${token}`;
  const keyPrefix = rawKey.slice(0, 18);
  return { rawKey, keyPrefix };
}

export async function hashApiKey(rawKey: string, pepper: string): Promise<string> {
  return hmacSha256Hex(pepper, rawKey);
}

export function generateWebhookSecret(): string {
  return `whsec_${randomBase64Url(32)}`;
}

export async function signWebhookPayload(
  secret: string,
  unixTimestamp: number,
  body: string
): Promise<string> {
  const sig = await hmacSha256Hex(secret, `${unixTimestamp}.${body}`);
  return `t=${unixTimestamp},v1=${sig}`;
}
