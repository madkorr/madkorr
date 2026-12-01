import { createHmac, timingSafeEqual } from 'node:crypto';
import { env } from '../config/env.js';

type AccessClaims = { sub: string; iss: 'devlens-api'; aud: 'devlens-app'; iat: number; exp: number };
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');

export function createAccessToken(userId: string): string {
  const now = Math.floor(Date.now() / 1000);
  const header = encode({ alg: 'HS256', typ: 'JWT' });
  const claims: AccessClaims = { sub: userId, iss: 'devlens-api', aud: 'devlens-app', iat: now, exp: now + 900 };
  const payload = encode(claims);
  const input = `${header}.${payload}`;
  const signature = createHmac('sha256', env.JWT_SECRET).update(input).digest('base64url');
  return `${input}.${signature}`;
}

export function verifyAccessToken(token: string): AccessClaims {
  if (token.length > 8192) throw new Error('Access token is too large');
  const [headerPart, payloadPart, signaturePart, extra] = token.split('.');
  if (!headerPart || !payloadPart || !signaturePart || extra !== undefined) throw new Error('Malformed access token');
  const header = JSON.parse(Buffer.from(headerPart, 'base64url').toString('utf8')) as { alg?: string; typ?: string };
  if (header.alg !== 'HS256' || header.typ !== 'JWT') throw new Error('Unsupported access token');
  const input = `${headerPart}.${payloadPart}`;
  const expected = createHmac('sha256', env.JWT_SECRET).update(input).digest();
  const received = Buffer.from(signaturePart, 'base64url');
  if (received.length !== expected.length || !timingSafeEqual(received, expected)) throw new Error('Invalid access token signature');
  const claims = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8')) as Partial<AccessClaims>;
  const now = Math.floor(Date.now() / 1000);
  if (typeof claims.sub !== 'string' || !claims.sub || claims.iss !== 'devlens-api' || claims.aud !== 'devlens-app' || typeof claims.exp !== 'number' || claims.exp <= now || typeof claims.iat !== 'number' || claims.iat > now + 60) throw new Error('Invalid access token claims');
  return claims as AccessClaims;
}
