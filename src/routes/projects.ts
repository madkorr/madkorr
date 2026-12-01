import type { FastifyPluginAsync } from 'fastify';
import { Queue } from 'bullmq';
import { z } from 'zod';
import { HttpError } from '../lib/errors.js';

const routes: FastifyPluginAsync = async app => {
  const queue = new Queue('github-sync', { connection: app.redis });
  app.addHook('onClose', async () => queue.close());
  const memberProject = async (projectId: string, userId: string) => {
    const project = await app.prisma.project.findFirst({ where: { id: projectId, workspace: { memberships: { some: { userId } } } }, select: { id: true } });
    if (!project) throw new HttpError(404, 'PROJECT_NOT_FOUND', 'Project not found.');
    return project;
  };

  app.get('/', { preHandler: (app as any).authenticate }, async request => {
    const q = z.object({ cursor: z.string().optional(), limit: z.coerce.number().int().min(1).max(100).default(25) }).parse(request.query);
    const projects = await app.prisma.project.findMany({ where: { workspace: { memberships: { some: { userId: (request as any).userId } } } }, take: q.limit + 1, ...(q.cursor ? { cursor: { id: q.cursor }, skip: 1 } : {}), orderBy: { updatedAt: 'desc' }, select: { id: true, name: true, fullName: true, private: true, defaultBranch: true, description: true, archived: true, lastSyncedAt: true, workspaceId: true, _count: { select: { issues: true, pullRequests: true } } } });
    const hasMore = projects.length > q.limit; const items = hasMore ? projects.slice(0, q.limit) : projects;
    return { items, nextCursor: hasMore ? items.at(-1)?.id ?? null : null };
  });
  app.get('/:projectId/overview', { preHandler: (app as any).authenticate }, async request => {
    const { projectId } = z.object({ projectId: z.string().min(1) }).parse((request as any).params);
    await memberProject(projectId, (request as any).userId);
    const since = new Date(Date.now() - 30 * 86400000);
    const [issues, pullRequests, syncRuns] = await Promise.all([
      app.prisma.issue.groupBy({ by: ['state'], where: { projectId }, _count: { _all: true } }),
      app.prisma.pullRequest.groupBy({ by: ['state'], where: { projectId }, _count: { _all: true } }),
      app.prisma.syncRun.findMany({ where: { projectId }, orderBy: { createdAt: 'desc' }, take: 5, select: { id: true, status: true, kind: true, error: true, createdAt: true, finishedAt: true } })
    ]);
    return { issueCounts: Object.fromEntries(issues.map(i => [i.state, i._count._all])), pullRequestCounts: Object.fromEntries(pullRequests.map(p => [p.state, p._count._all])), recentPullRequests: await app.prisma.pullRequest.findMany({ where: { projectId, openedAt: { gte: since } }, orderBy: { openedAt: 'desc' }, take: 10, select: { id: true, number: true, title: true, state: true, author: true, url: true, openedAt: true, mergedAt: true } }), syncRuns };
  });
  app.get('/:projectId/issues', { preHandler: (app as any).authenticate }, async request => {
    const params = z.object({ projectId: z.string().min(1) }).parse((request as any).params);
    const query = z.object({ state: z.enum(['open', 'closed', 'all']).default('open'), cursor: z.string().optional(), limit: z.coerce.number().int().min(1).max(100).default(50) }).parse(request.query);
    await memberProject(params.projectId, (request as any).userId);
    const rows = await app.prisma.issue.findMany({ where: { projectId: params.projectId, ...(query.state === 'all' ? {} : { state: query.state }) }, take: query.limit + 1, ...(query.cursor ? { cursor: { id: query.cursor }, skip: 1 } : {}), orderBy: [{ openedAt: 'desc' }, { id: 'desc' }], select: { id: true, number: true, title: true, state: true, labels: true, author: true, url: true, openedAt: true, closedAt: true } });
    const hasMore = rows.length > query.limit; const items = hasMore ? rows.slice(0, query.limit) : rows;
    return { items, nextCursor: hasMore ? items.at(-1)?.id ?? null : null };
  });
  app.get('/:projectId/pull-requests', { preHandler: (app as any).authenticate }, async request => {
    const params = z.object({ projectId: z.string().min(1) }).parse((request as any).params);
    const query = z.object({ state: z.enum(['open', 'closed', 'all']).default('open'), cursor: z.string().optional(), limit: z.coerce.number().int().min(1).max(100).default(50) }).parse(request.query);
    await memberProject(params.projectId, (request as any).userId);
    const rows = await app.prisma.pullRequest.findMany({ where: { projectId: params.projectId, ...(query.state === 'all' ? {} : { state: query.state }) }, take: query.limit + 1, ...(query.cursor ? { cursor: { id: query.cursor }, skip: 1 } : {}), orderBy: [{ openedAt: 'desc' }, { id: 'desc' }], select: { id: true, number: true, title: true, state: true, author: true, url: true, additions: true, deletions: true, openedAt: true, mergedAt: true, closedAt: true } });
    const hasMore = rows.length > query.limit; const items = hasMore ? rows.slice(0, query.limit) : rows;
    return { items, nextCursor: hasMore ? items.at(-1)?.id ?? null : null };
  });
  app.post('/:projectId/analyze', { preHandler: (app as any).authenticate }, async (request, reply) => {
    const { projectId } = z.object({ projectId: z.string().min(1) }).parse((request as any).params);
    await memberProject(projectId, (request as any).userId);
    const account = await app.prisma.oAuthAccount.findUnique({ where: { userId_provider: { userId: (request as any).userId, provider: 'GITHUB' } } });
    if (!account) throw new HttpError(409, 'GITHUB_NOT_CONNECTED', 'Connect GitHub before analyzing a repository.');
    const active = await app.prisma.analysisRun.findFirst({ where: { projectId, status: { in: ['QUEUED','RUNNING'] } }, select: { id: true } });
    if (active) throw new HttpError(409, 'ANALYSIS_ALREADY_RUNNING', 'An analysis is already running for this repository.');
    const project = await app.prisma.project.findUniqueOrThrow({ where: { id: projectId }, select: { defaultBranch: true } });
    const run = await app.prisma.analysisRun.create({ data: { projectId, branch: project.defaultBranch } });
    try {
      await queue.add('analyze-project', { analysisRunId: run.id, projectId, accessToken: account.accessToken }, { jobId: run.id, attempts: 2, backoff: { type: 'exponential', delay: 5000 }, removeOnComplete: 200, removeOnFail: 500 });
    } catch (error) {
      await app.prisma.analysisRun.update({ where: { id: run.id }, data: { status: 'FAILED', error: 'Could not add the analysis job to the queue.', finishedAt: new Date() } });
      throw error;
    }
    return reply.code(202).send({ analysisId: run.id, status: run.status });
  });
  app.get('/:projectId/analysis', { preHandler: (app as any).authenticate }, async request => {
    const { projectId } = z.object({ projectId: z.string().min(1) }).parse((request as any).params);
    await memberProject(projectId, (request as any).userId);
    const run = await app.prisma.analysisRun.findFirst({ where: { projectId }, orderBy: { createdAt: 'desc' }, include: { findings: { orderBy: [{ severity: 'asc' }, { createdAt: 'desc' }] } } });
    if (!run) return { run: null, findings: [], counts: {} };
    const counts = await app.prisma.finding.groupBy({ by: ['severity','status'], where: { analysisRunId: run.id }, _count: { _all: true } });
    return { run, findings: run.findings, counts: counts.map(item => ({ severity: item.severity, status: item.status, count: item._count._all })) };
  });
};
export default routes;
