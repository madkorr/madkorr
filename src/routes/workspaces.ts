import type { FastifyPluginAsync } from 'fastify';
import { z } from 'zod';
import { HttpError } from '../lib/errors.js';
const routes: FastifyPluginAsync = async app => {
  app.get('/', { preHandler: (app as any).authenticate }, async request => {
    return app.prisma.workspace.findMany({ where: { memberships: { some: { userId: (request as any).userId } } }, orderBy: { createdAt: 'asc' }, select: { id: true, name: true, slug: true, createdAt: true, memberships: { where: { userId: (request as any).userId }, select: { role: true } }, _count: { select: { projects: true } } } });
  });
  app.get('/dashboard', { preHandler: (app as any).authenticate }, async request => {
    const query = z.object({ workspaceId: z.string().min(1) }).parse(request.query);
    const userId = (request as any).userId as string;
    const membership = await app.prisma.membership.findFirst({ where: { workspaceId: query.workspaceId, userId }, select: { id: true } });
    if (!membership) throw new HttpError(404, 'WORKSPACE_NOT_FOUND', 'Workspace not found.');
    const projectScope = { workspaceId: query.workspaceId };
    const [projectCount, openIssues, openPullRequests, recentPullRequests, recentSyncRuns] = await Promise.all([
      app.prisma.project.count({ where: projectScope }),
      app.prisma.issue.count({ where: { state: 'open', project: projectScope } }),
      app.prisma.pullRequest.count({ where: { state: 'open', project: projectScope } }),
      app.prisma.pullRequest.findMany({ where: { project: projectScope }, orderBy: { openedAt: 'desc' }, take: 8, select: { id: true, number: true, title: true, state: true, author: true, url: true, openedAt: true, mergedAt: true, project: { select: { name: true, fullName: true } } } }),
      app.prisma.syncRun.findMany({ where: { project: projectScope }, orderBy: { createdAt: 'desc' }, take: 5, select: { id: true, status: true, kind: true, createdAt: true, finishedAt: true, project: { select: { name: true } } } })
    ]);
    return { projectCount, openIssues, openPullRequests, recentPullRequests, recentSyncRuns };
  });
};
export default routes;
