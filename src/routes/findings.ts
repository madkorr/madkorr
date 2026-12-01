import type { FastifyPluginAsync } from 'fastify';
import { z } from 'zod';
import { HttpError } from '../lib/errors.js';

const routes: FastifyPluginAsync = async app => {
  app.patch('/:findingId/status', { preHandler: (app as any).authenticate }, async request => {
    const params = z.object({ findingId: z.string().min(1) }).parse((request as any).params);
    const body = z.object({ status: z.enum(['OPEN','RESOLVED','ACCEPTED']) }).parse(request.body);
    const finding = await app.prisma.finding.findFirst({ where: { id: params.findingId, project: { workspace: { memberships: { some: { userId: (request as any).userId } } } } }, select: { id: true } });
    if (!finding) throw new HttpError(404, 'FINDING_NOT_FOUND', 'Finding not found.');
    return app.prisma.finding.update({ where: { id: finding.id }, data: { status: body.status }, select: { id: true, status: true } });
  });
};
export default routes;
