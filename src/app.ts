import Fastify from 'fastify';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import { ZodError } from 'zod';
import { readFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { env } from './config/env.js';
import prismaPlugin from './plugins/prisma.js';
import redisPlugin from './plugins/redis.js';
import authPlugin from './plugins/auth.js';
import authRoutes from './routes/auth.js';
import projectRoutes from './routes/projects.js';
import githubRoutes from './routes/github.js';
import healthRoutes from './routes/health.js';
import workspaceRoutes from './routes/workspaces.js';
import findingRoutes from './routes/findings.js';
import { HttpError } from './lib/errors.js';

export async function buildApp() {
  const app = Fastify({ logger: { level: env.NODE_ENV === 'production' ? 'info' : 'debug', redact: ['req.headers.authorization', 'req.headers.cookie', 'res.headers["set-cookie"]'] }, trustProxy: env.TRUST_PROXY, bodyLimit: 1_048_576, requestTimeout: 30_000 });
  app.addContentTypeParser('application/json', { parseAs: 'buffer', bodyLimit: 1_048_576 }, (request, body, done) => {
    if (request.url.split('?')[0] === '/api/v1/integrations/github/webhook') return done(null, body);
    try { done(null, JSON.parse(body.toString('utf8'))); }
    catch { done(new Error('Malformed JSON body')); }
  });
  await app.register(helmet, { contentSecurityPolicy: false });
  await app.register(cors, { origin: env.WEB_ORIGIN, credentials: true, methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'] });
  await app.register(prismaPlugin); await app.register(redisPlugin);
  await app.register(rateLimit, { max: 120, timeWindow: '1 minute', redis: app.redis, skipOnError: false });
  await app.register(authPlugin);
  app.get('/', async (_request, reply) => {
    const nonce = randomBytes(18).toString('base64');
    const html = (await readFile(new URL('../index.html', import.meta.url), 'utf8')).replace('<style>', `<style nonce="${nonce}">`).replace('<script>', `<script nonce="${nonce}">`);
    reply.header('Content-Security-Policy', `default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; img-src 'self' data:; connect-src 'self'; script-src 'self' 'nonce-${nonce}'; style-src 'self' 'nonce-${nonce}'; style-src-attr 'unsafe-inline'`);
    return reply.type('text/html; charset=utf-8').send(html);
  });
  app.setErrorHandler((error, request, reply) => {
    if (error instanceof HttpError) return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    if (error instanceof ZodError) return reply.code(400).send({ error: { code: 'VALIDATION_ERROR', message: 'Request data is invalid.' } });
    if ((error as any).validation) return reply.code(400).send({ error: { code: 'VALIDATION_ERROR', message: 'Request data is invalid.' } });
    if ((error as any).statusCode === 400) return reply.code(400).send({ error: { code: 'BAD_REQUEST', message: 'Request body is malformed.' } });
    request.log.error({ err: error }, 'Request failed');
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: 'An unexpected error occurred.' } });
  });
  await app.register(healthRoutes, { prefix: '/health' });
  await app.register(authRoutes, { prefix: '/api/v1/auth' });
  await app.register(workspaceRoutes, { prefix: '/api/v1/workspaces' });
  await app.register(projectRoutes, { prefix: '/api/v1/projects' });
  await app.register(findingRoutes, { prefix: '/api/v1/findings' });
  await app.register(githubRoutes, { prefix: '/api/v1/integrations/github' });
  return app;
}
