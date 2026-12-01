import type { FastifyPluginAsync } from 'fastify';
const routes: FastifyPluginAsync = async app => {
  app.get('/live', async () => ({ status: 'ok' }));
  app.get('/ready', async (_request, reply) => {
    const results = await Promise.allSettled([app.prisma.$queryRaw`SELECT 1`, app.redis.ping()]);
    const ready = results.every(r => r.status === 'fulfilled');
    return reply.code(ready ? 200 : 503).send({ status: ready ? 'ok' : 'unavailable', checks: { database: results[0]?.status === 'fulfilled', queue: results[1]?.status === 'fulfilled' } });
  });
};
export default routes;
