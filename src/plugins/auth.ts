import fp from 'fastify-plugin';
import type { FastifyPluginAsync } from 'fastify';
import { verifyAccessToken } from '../lib/jwt.js';

declare module 'fastify' { interface FastifyRequest { userId: string } }
const plugin: FastifyPluginAsync = async app => {
  app.decorate('authenticate', async (request: any, reply: any) => {
    try {
      const value = request.headers.authorization;
      if (typeof value !== 'string' || !value.startsWith('Bearer ')) throw new Error('Missing bearer token');
      request.userId = verifyAccessToken(value.slice(7)).sub;
    } catch {
      return reply.code(401).send({ error: { code: 'UNAUTHORIZED', message: 'Authentication required' } });
    }
  });
};
export default fp(plugin);
