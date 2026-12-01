import type { FastifyPluginAsync } from 'fastify';
import argon2 from 'argon2';
import { z } from 'zod';
import { HttpError } from '../lib/errors.js';
import { randomToken, sha256 } from '../lib/crypto.js';
import { createAccessToken } from '../lib/jwt.js';

const credentials = z.object({ email: z.email().transform(v => v.toLowerCase()), password: z.string().min(12).max(128), name: z.string().trim().min(1).max(80).optional() });
const routes: FastifyPluginAsync = async app => {
  app.post('/register', { config: { rateLimit: { max: 8, timeWindow: '1 minute' } } }, async (request, reply) => {
    const body = credentials.safeParse(request.body);
    if (!body.success) throw new HttpError(400, 'VALIDATION_ERROR', 'Provide a valid email and a password of at least 12 characters.');
    const { email, password, name } = body.data;
    const exists = await app.prisma.user.findUnique({ where: { email }, select: { id: true } });
    if (exists) throw new HttpError(409, 'ACCOUNT_EXISTS', 'An account with this email already exists.');
    const passwordHash = await argon2.hash(password, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
    const base = email.split('@')[0]!.replace(/[^a-z0-9-]/gi, '-').toLowerCase().slice(0, 35) || 'workspace';
    let user;
    try {
      user = await app.prisma.user.create({
        data: {
          email, ...(name ? { name } : {}), passwordHash,
          memberships: { create: { role: 'OWNER', workspace: { create: { name: name ? `${name}'s workspace` : 'My workspace', slug: `${base}-${randomToken(4).toLowerCase()}` } } } }
        },
        select: { id: true, email: true, name: true, createdAt: true }
      });
    } catch (error) {
      if (typeof error === 'object' && error !== null && 'code' in error && error.code === 'P2002') throw new HttpError(409, 'ACCOUNT_EXISTS', 'An account with this email already exists.');
      throw error;
    }
    const session = randomToken(); await app.prisma.session.create({ data: { userId: user.id, tokenHash: sha256(session), expiresAt: new Date(Date.now() + 30 * 86400000) } });
    return reply.code(201).send({ user, accessToken: createAccessToken(user.id), refreshToken: session, tokenType: 'Bearer', expiresIn: 900 });
  });
  app.post('/login', { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } }, async (request) => {
    const body = z.object({ email: z.email().transform(v => v.toLowerCase()), password: z.string().min(1).max(128) }).safeParse(request.body);
    if (!body.success) throw new HttpError(400, 'VALIDATION_ERROR', 'Email and password are required.');
    const user = await app.prisma.user.findUnique({ where: { email: body.data.email } });
    if (!user || !(await argon2.verify(user.passwordHash, body.data.password))) throw new HttpError(401, 'INVALID_CREDENTIALS', 'Email or password is incorrect.');
    const session = randomToken(); await app.prisma.session.create({ data: { userId: user.id, tokenHash: sha256(session), expiresAt: new Date(Date.now() + 30 * 86400000) } });
    return { user: { id: user.id, email: user.email, name: user.name }, accessToken: createAccessToken(user.id), refreshToken: session, tokenType: 'Bearer', expiresIn: 900 };
  });
  app.post('/refresh', { config: { rateLimit: { max: 30, timeWindow: '1 minute' } } }, async (request) => {
    const body = z.object({ refreshToken: z.string().min(32) }).safeParse(request.body);
    if (!body.success) throw new HttpError(400, 'VALIDATION_ERROR', 'Refresh token is required.');
    const hash = sha256(body.data.refreshToken);
    const old = await app.prisma.session.findUnique({ where: { tokenHash: hash } });
    if (!old || old.expiresAt <= new Date()) throw new HttpError(401, 'INVALID_SESSION', 'Session expired. Please sign in again.');
    const next = randomToken();
    await app.prisma.$transaction(async tx => {
      const deleted = await tx.session.deleteMany({ where: { id: old.id, tokenHash: hash, expiresAt: { gt: new Date() } } });
      if (deleted.count !== 1) throw new HttpError(401, 'INVALID_SESSION', 'Session expired. Please sign in again.');
      await tx.session.create({ data: { userId: old.userId, tokenHash: sha256(next), expiresAt: new Date(Date.now() + 30 * 86400000) } });
    });
    return { accessToken: createAccessToken(old.userId), refreshToken: next, tokenType: 'Bearer', expiresIn: 900 };
  });
  app.post('/logout', async (request, reply) => {
    const body = z.object({ refreshToken: z.string().min(32) }).safeParse(request.body);
    if (body.success) await app.prisma.session.deleteMany({ where: { tokenHash: sha256(body.data.refreshToken) } });
    return reply.code(204).send();
  });
  app.get('/me', { preHandler: (app as any).authenticate }, async request => app.prisma.user.findUnique({ where: { id: (request as any).userId }, select: { id: true, email: true, name: true, createdAt: true } }));
};
export default routes;
