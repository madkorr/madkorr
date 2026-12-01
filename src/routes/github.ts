import type { FastifyPluginAsync } from 'fastify';
import { Prisma } from '@prisma/client';
import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { Queue } from 'bullmq';
import { z } from 'zod';
import { env } from '../config/env.js';
import { decrypt, encrypt, randomToken, sha256 } from '../lib/crypto.js';
import { HttpError } from '../lib/errors.js';

const syncQueueName = 'github-sync';
function nextPage(link: string, base: string): string | null {
  const href = link.split(',').map(part => part.trim()).find(part => part.endsWith('rel="next"'))?.match(/<([^>]+)>/)?.[1];
  if (!href) return null;
  const next = new URL(href, base);
  if (next.origin !== 'https://api.github.com') throw new HttpError(502, 'GITHUB_API_ERROR', 'GitHub returned an invalid pagination link.');
  return next.toString();
}
async function listRepositories(token: string) {
  let url: string | null = 'https://api.github.com/user/repos?per_page=100&sort=updated';
  const rows: z.infer<typeof repositorySchema>[] = [];
  while (url) {
    const response: Response = await fetch(url, { signal: AbortSignal.timeout(15_000), headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' } });
    if (!response.ok) throw new HttpError(response.status === 403 || response.status === 429 ? 429 : 502, 'GITHUB_API_ERROR', 'Could not list GitHub repositories.');
    rows.push(...repositorySchema.array().parse(await response.json()));
    url = nextPage(response.headers.get('link') ?? '', url);
  }
  return rows;
}
const repositorySchema = z.object({ id: z.number(), name: z.string(), full_name: z.string(), private: z.boolean(), default_branch: z.string(), description: z.string().nullable(), archived: z.boolean() });
async function upsertRepositories(tx: Prisma.TransactionClient, workspaceId: string, repos: z.infer<typeof repositorySchema>[]) {
  for (let offset = 0; offset < repos.length; offset += 500) {
    const now = new Date().toISOString();
    const rows = repos.slice(offset, offset + 500).map(repo => ({
      id: randomUUID(), workspaceId, name: repo.name, fullName: repo.full_name, providerId: String(repo.id),
      isPrivate: repo.private, defaultBranch: repo.default_branch, description: repo.description,
      archived: repo.archived, createdAt: now, updatedAt: now
    }));
    await tx.$executeRaw`
      INSERT INTO "Project" ("id", "workspaceId", "name", "fullName", "providerId", "private", "defaultBranch", "description", "archived", "createdAt", "updatedAt")
      SELECT row_data."id", row_data."workspaceId", row_data."name", row_data."fullName", row_data."providerId", row_data."isPrivate", row_data."defaultBranch", row_data."description", row_data."archived", row_data."createdAt", row_data."updatedAt"
      FROM jsonb_to_recordset(${JSON.stringify(rows)}::jsonb) AS row_data(
        "id" text, "workspaceId" text, "name" text, "fullName" text, "providerId" text,
        "isPrivate" boolean, "defaultBranch" text, "description" text, "archived" boolean,
        "createdAt" timestamptz, "updatedAt" timestamptz
      )
      ON CONFLICT ("workspaceId", "providerId") DO UPDATE SET
        "name" = EXCLUDED."name", "fullName" = EXCLUDED."fullName", "private" = EXCLUDED."private",
        "defaultBranch" = EXCLUDED."defaultBranch", "description" = EXCLUDED."description",
        "archived" = EXCLUDED."archived", "updatedAt" = EXCLUDED."updatedAt"
    `;
  }
}
const routes: FastifyPluginAsync = async app => {
  const queue = new Queue(syncQueueName, { connection: app.redis });
  app.addHook('onClose', async () => queue.close());
  app.get('/connect', { preHandler: (app as any).authenticate }, async (request, reply) => {
    if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) throw new HttpError(503, 'INTEGRATION_UNCONFIGURED', 'GitHub integration is not configured.');
    const state = randomToken();
    await app.prisma.oAuthState.deleteMany({ where: { expiresAt: { lte: new Date() } } });
    await app.prisma.oAuthState.create({ data: { stateHash: sha256(state), userId: (request as any).userId, expiresAt: new Date(Date.now() + 10 * 60_000) } });
    const url = new URL('https://github.com/login/oauth/authorize');
    url.searchParams.set('client_id', env.GITHUB_CLIENT_ID); url.searchParams.set('redirect_uri', env.GITHUB_CALLBACK_URL); url.searchParams.set('scope', 'read:user user:email repo'); url.searchParams.set('state', state);
    if ((request.query as { format?: string })?.format === 'json') return { url: url.toString() };
    return reply.redirect(url.toString());
  });
  app.get('/callback', { logLevel: 'silent' }, async (request, reply) => {
    const query = z.object({ code: z.string(), state: z.string() }).safeParse(request.query);
    if (!query.success) throw new HttpError(400, 'OAUTH_CALLBACK_INVALID', 'GitHub authorization could not be completed.');
    const now = new Date();
    const record = await app.prisma.oAuthState.findUnique({ where: { stateHash: sha256(query.data.state) } });
    if (!record || record.expiresAt <= now) throw new HttpError(400, 'OAUTH_STATE_INVALID', 'Authorization expired. Please try connecting again.');
    const consumed = await app.prisma.oAuthState.deleteMany({ where: { id: record.id, expiresAt: { gt: now } } });
    if (consumed.count !== 1) throw new HttpError(400, 'OAUTH_STATE_INVALID', 'Authorization expired. Please try connecting again.');
    const tokenResponse = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      signal: AbortSignal.timeout(15_000),
      headers: { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: env.GITHUB_CLIENT_ID, client_secret: env.GITHUB_CLIENT_SECRET, code: query.data.code, redirect_uri: env.GITHUB_CALLBACK_URL }).toString()
    });
    if (!tokenResponse.ok) throw new HttpError(502, 'GITHUB_OAUTH_FAILED', 'Could not exchange GitHub authorization.');
    const tokenData = z.object({ access_token: z.string().optional(), scope: z.string().optional(), error: z.string().optional() }).safeParse(await tokenResponse.json());
    if (!tokenData.success) throw new HttpError(502, 'GITHUB_OAUTH_FAILED', 'GitHub returned an unreadable token response.');
    const accessToken = tokenData.data.access_token;
    if (tokenData.data.error || !accessToken) {
      const providerError = tokenData.data.error ?? 'missing_access_token';
      request.log.warn({ providerError }, 'GitHub OAuth token exchange was rejected');
      const messages: Record<string, string> = {
        incorrect_client_credentials: 'GitHub rejected the Client ID or Client Secret. Check that both values in Render belong to the same OAuth App.',
        redirect_uri_mismatch: 'The callback URL in GitHub does not exactly match this website’s callback URL.',
        bad_verification_code: 'GitHub’s one-time authorization code expired. Start Connect GitHub again and finish promptly.',
        unverified_user_email: 'Verify your primary email address in GitHub, then try again.'
      };
      throw new HttpError(502, 'GITHUB_OAUTH_FAILED', messages[providerError] ?? 'GitHub rejected the authorization. Check the Render logs for a safe error code, then try again.');
    }
    const gh = await fetch('https://api.github.com/user', { signal: AbortSignal.timeout(15_000), headers: { authorization: `Bearer ${accessToken}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' } });
    if (!gh.ok) throw new HttpError(502, 'GITHUB_PROFILE_FAILED', 'Could not read the GitHub account.');
    const profile = z.object({ id: z.number(), login: z.string() }).parse(await gh.json());
    const linked = await app.prisma.oAuthAccount.findUnique({ where: { provider_providerUserId: { provider: 'GITHUB', providerUserId: String(profile.id) } }, select: { userId: true } });
    if (linked && linked.userId !== record.userId) throw new HttpError(409, 'GITHUB_ACCOUNT_IN_USE', 'This GitHub account is already connected to another DevLens account.');
    await app.prisma.oAuthAccount.upsert({ where: { userId_provider: { userId: record.userId, provider: 'GITHUB' } }, create: { userId: record.userId, provider: 'GITHUB', providerUserId: String(profile.id), accessToken: encrypt(accessToken), scopes: (tokenData.data.scope ?? '').split(',').filter(Boolean) }, update: { providerUserId: String(profile.id), accessToken: encrypt(accessToken), scopes: (tokenData.data.scope ?? '').split(',').filter(Boolean) } });
    const url = new URL('/?github=connected', env.WEB_ORIGIN); return reply.redirect(url.toString());
  });
  app.post('/sync', { preHandler: (app as any).authenticate }, async (request, reply) => {
    const body = z.object({ workspaceId: z.string().min(1) }).safeParse(request.body);
    if (!body.success) throw new HttpError(400, 'VALIDATION_ERROR', 'workspaceId is required.');
    const membership = await app.prisma.membership.findFirst({ where: { workspaceId: body.data.workspaceId, userId: (request as any).userId }, select: { id: true } });
    if (!membership) throw new HttpError(404, 'WORKSPACE_NOT_FOUND', 'Workspace not found.');
    const account = await app.prisma.oAuthAccount.findUnique({ where: { userId_provider: { userId: (request as any).userId, provider: 'GITHUB' } } });
    if (!account) throw new HttpError(409, 'GITHUB_NOT_CONNECTED', 'Connect GitHub before syncing repositories.');
    const accessToken = decrypt(account.accessToken);
    const repos = await listRepositories(accessToken);
    const results = await app.prisma.$transaction(async tx => {
      await upsertRepositories(tx, body.data.workspaceId, repos);
      return repos.length;
    });
    const projectRows = await app.prisma.project.findMany({ where: { workspaceId: body.data.workspaceId, providerId: { in: repos.map(r => String(r.id)) } }, select: { id: true } });
    for (const project of projectRows) {
      const run = await app.prisma.syncRun.create({ data: { projectId: project.id, kind: 'github-issues-prs' } });
      await queue.add('sync-project', { syncRunId: run.id, projectId: project.id, accessToken: encrypt(accessToken) }, { jobId: run.id, attempts: 5, backoff: { type: 'exponential', delay: 5000 }, removeOnComplete: 500, removeOnFail: 1000 });
    }
    return reply.code(202).send({ repositoriesImported: results, syncsQueued: projectRows.length });
  });
  app.get('/status', { preHandler: (app as any).authenticate }, async request => {
    const account = await app.prisma.oAuthAccount.findUnique({ where: { userId_provider: { userId: (request as any).userId, provider: 'GITHUB' } }, select: { providerUserId: true, scopes: true, createdAt: true, updatedAt: true } });
    return { connected: Boolean(account), account: account ? { ...account } : null };
  });
  app.delete('/connection', { preHandler: (app as any).authenticate }, async (_request, reply) => {
    await app.prisma.oAuthAccount.deleteMany({ where: { userId: (_request as any).userId, provider: 'GITHUB' } });
    return reply.code(204).send();
  });
  app.post('/webhook', async (request, reply) => {
    if (!env.GITHUB_WEBHOOK_SECRET) throw new HttpError(503, 'WEBHOOK_UNCONFIGURED', 'GitHub webhook is not configured.');
    const signature = request.headers['x-hub-signature-256']; const delivery = request.headers['x-github-delivery']; const event = request.headers['x-github-event'];
    if (typeof signature !== 'string' || typeof delivery !== 'string' || typeof event !== 'string' || !Buffer.isBuffer(request.body)) throw new HttpError(400, 'WEBHOOK_INVALID', 'Invalid webhook request.');
    const expected = `sha256=${createHmac('sha256', env.GITHUB_WEBHOOK_SECRET).update(request.body).digest('hex')}`;
    const a = Buffer.from(signature); const b = Buffer.from(expected);
    if (a.length !== b.length || !timingSafeEqual(a, b)) throw new HttpError(401, 'WEBHOOK_SIGNATURE_INVALID', 'Webhook signature is invalid.');
    let duplicate = false;
    try { await app.prisma.webhookEvent.create({ data: { provider: 'github', deliveryId: delivery, event } }); }
    catch (error: any) { if (error?.code === 'P2002') duplicate = true; else throw error; }
    await queue.add('webhook-event', { event, deliveryId: delivery }, { jobId: delivery, removeOnComplete: 1000 });
    return reply.code(202).send({ accepted: true, duplicate });
  });
};
export default routes;
