import fp from 'fastify-plugin';
import { Redis } from 'ioredis';
import type { FastifyPluginAsync } from 'fastify';
import { env } from '../config/env.js';
declare module 'fastify' { interface FastifyInstance { redis: Redis } }
const plugin: FastifyPluginAsync = async app => {
  const redis = new Redis(env.REDIS_URL, { maxRetriesPerRequest: null, enableReadyCheck: true });
  await redis.ping(); app.decorate('redis', redis); app.addHook('onClose', async () => redis.quit());
};
export default fp(plugin);
