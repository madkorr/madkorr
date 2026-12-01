import 'dotenv/config';
import { z } from 'zod';

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  HOST: z.string().default('0.0.0.0'),
  TRUST_PROXY: z.string().default('').transform(value => {
    const proxy = value.trim();
    if (!proxy) return false;
    if (/^\d+$/.test(proxy)) {
      const hops = Number(proxy);
      return (_address: string, hop: number) => hop < hops;
    }
    return proxy.split(',').map(value => value.trim()).filter(Boolean);
  }),
  WEB_ORIGIN: z.string().url().optional(),
  DATABASE_URL: z.string().url(), REDIS_URL: z.string().url(),
  JWT_SECRET: z.string().min(32), TOKEN_ENCRYPTION_KEY: z.string().min(1),
  GITHUB_CLIENT_ID: z.string().default(''), GITHUB_CLIENT_SECRET: z.string().default(''),
  GITHUB_CALLBACK_URL: z.string().url().optional(), GITHUB_WEBHOOK_SECRET: z.string().default('')
}).superRefine((value, context) => {
  const webOrigin = new URL(value.WEB_ORIGIN ?? process.env.RENDER_EXTERNAL_URL ?? 'http://localhost:4000');
  const callback = value.GITHUB_CALLBACK_URL ? new URL(value.GITHUB_CALLBACK_URL) : new URL('/api/v1/integrations/github/callback', webOrigin);
  const hasGithubCredentials = Boolean(value.GITHUB_CLIENT_ID || value.GITHUB_CLIENT_SECRET);
  if (Boolean(value.GITHUB_CLIENT_ID) !== Boolean(value.GITHUB_CLIENT_SECRET)) context.addIssue({ code: 'custom', path: ['GITHUB_CLIENT_ID'], message: 'Set both GitHub OAuth values or leave both empty until GitHub is configured.' });
  if (hasGithubCredentials && callback.origin !== webOrigin.origin) context.addIssue({ code: 'custom', path: ['GITHUB_CALLBACK_URL'], message: 'GitHub callback must use the same origin as WEB_ORIGIN.' });
  if (!['postgres:', 'postgresql:'].includes(new URL(value.DATABASE_URL).protocol)) context.addIssue({ code: 'custom', path: ['DATABASE_URL'], message: 'DATABASE_URL must use PostgreSQL.' });
  if (!['redis:', 'rediss:'].includes(new URL(value.REDIS_URL).protocol)) context.addIssue({ code: 'custom', path: ['REDIS_URL'], message: 'REDIS_URL must use Redis.' });
  const encryptionKey = /^[a-fA-F0-9]{64}$/.test(value.TOKEN_ENCRYPTION_KEY)
    ? Buffer.from(value.TOKEN_ENCRYPTION_KEY, 'hex')
    : Buffer.from(value.TOKEN_ENCRYPTION_KEY, 'base64');
  if (encryptionKey.length !== 32) context.addIssue({ code: 'custom', path: ['TOKEN_ENCRYPTION_KEY'], message: 'TOKEN_ENCRYPTION_KEY must encode exactly 32 random bytes as hex or base64.' });
  if (value.NODE_ENV === 'production') {
    if (webOrigin.protocol !== 'https:' || (hasGithubCredentials && callback.protocol !== 'https:')) context.addIssue({ code: 'custom', path: ['WEB_ORIGIN'], message: 'Production web and OAuth callback URLs must use HTTPS.' });
    if (value.TRUST_PROXY === false || (Array.isArray(value.TRUST_PROXY) && (!value.TRUST_PROXY.length || value.TRUST_PROXY.some(proxy => /replace|example/i.test(proxy))))) context.addIssue({ code: 'custom', path: ['TRUST_PROXY'], message: 'Set TRUST_PROXY to the number of trusted proxy hops or trusted proxy IPs/CIDRs.' });
    if (new URL(value.REDIS_URL).protocol !== 'rediss:') context.addIssue({ code: 'custom', path: ['REDIS_URL'], message: 'Production Redis connections must use TLS (rediss://).' });
    if (!['require', 'verify-ca', 'verify-full'].includes(new URL(value.DATABASE_URL).searchParams.get('sslmode') ?? '')) context.addIssue({ code: 'custom', path: ['DATABASE_URL'], message: 'Production PostgreSQL connections must set sslmode=require or stronger.' });
    if (hasGithubCredentials && (/^(provide|generate|replace|example)/i.test(value.GITHUB_CLIENT_ID) || /^(provide|generate|replace|example)/i.test(value.GITHUB_CLIENT_SECRET))) context.addIssue({ code: 'custom', path: ['GITHUB_CLIENT_ID'], message: 'Use real GitHub OAuth credentials, or leave both unset until GitHub is configured.' });
    if (value.JWT_SECRET.length < 43 || /replace|change.?me|example|devlens|generate/i.test(value.JWT_SECRET)) context.addIssue({ code: 'custom', path: ['JWT_SECRET'], message: 'Use a unique random production JWT secret of at least 43 characters.' });
  }
});

const parsed = schema.parse(process.env);
export const env = {
  ...parsed,
  WEB_ORIGIN: parsed.WEB_ORIGIN ?? process.env.RENDER_EXTERNAL_URL ?? 'http://localhost:4000',
  GITHUB_CALLBACK_URL: parsed.GITHUB_CALLBACK_URL ?? new URL('/api/v1/integrations/github/callback', parsed.WEB_ORIGIN ?? process.env.RENDER_EXTERNAL_URL ?? 'http://localhost:4000').toString()
};
