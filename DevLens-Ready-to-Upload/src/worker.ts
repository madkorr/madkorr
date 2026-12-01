import { Worker, Queue } from 'bullmq';
import { randomUUID } from 'node:crypto';
import { Prisma, PrismaClient } from '@prisma/client';
import { PrismaPg } from '@prisma/adapter-pg';
import { Redis } from 'ioredis';
import { z } from 'zod';
import { env } from './config/env.js';
import { decrypt } from './lib/crypto.js';
import { analyzeSource, checkDependencies, isSourcePath, parseLockfile, type FindingDraft, type SourceFile } from './services/analyzer.js';

const prisma = new PrismaClient({ adapter: new PrismaPg({ connectionString: env.DATABASE_URL }) });
const redis = new Redis(env.REDIS_URL, { maxRetriesPerRequest: null });
const queue = new Queue('github-sync', { connection: redis });

const issueSchema = z.object({ id: z.number(), number: z.number(), title: z.string(), state: z.string(), html_url: z.string().url(), user: z.object({ login: z.string() }).nullable(), labels: z.array(z.object({ name: z.string() })), created_at: z.string(), closed_at: z.string().nullable(), pull_request: z.unknown().optional() });
const prSchema = z.object({ id: z.number(), number: z.number(), title: z.string(), state: z.string(), html_url: z.string().url(), user: z.object({ login: z.string() }).nullable(), additions: z.number().optional(), deletions: z.number().optional(), created_at: z.string(), merged_at: z.string().nullable(), closed_at: z.string().nullable() });
const treeSchema = z.object({ truncated: z.boolean().optional(), tree: z.array(z.object({ path: z.string(), type: z.string(), sha: z.string(), size: z.number().optional() })) });

async function getPages<T>(path: string, token: string, schema: z.ZodType<T>): Promise<T[]> {
  let url: string | null = `https://api.github.com/repos/${path}?per_page=100&state=all`;
  const rows: T[] = [];
  while (url) {
    const response: Response = await fetch(url, { signal: AbortSignal.timeout(20_000), headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' } });
    if (response.status === 403 || response.status === 429) throw new Error(`GitHub rate limited the request (${response.status})`);
    if (!response.ok) throw new Error(`GitHub API returned ${response.status}`);
    rows.push(...z.array(schema).parse(await response.json()));
    const link = response.headers.get('link') ?? '';
    const href = link.split(',').map(part => part.trim()).find(part => part.endsWith('rel="next"'))?.match(/<([^>]+)>/)?.[1];
    if (!href) url = null;
    else {
      const nextUrl: URL = new URL(href, url);
      if (nextUrl.origin !== 'https://api.github.com') throw new Error('GitHub returned an invalid pagination link');
      url = nextUrl.toString();
    }
  }
  return rows;
}

async function bulkUpsertIssues(tx: Prisma.TransactionClient, projectId: string, issues: z.infer<typeof issueSchema>[]) {
  for (let offset = 0; offset < issues.length; offset += 500) {
    const rows = issues.slice(offset, offset + 500).map(issue => ({
      id: randomUUID(), projectId, providerId: String(issue.id), number: issue.number, title: issue.title,
      state: issue.state, labels: issue.labels.map(label => label.name), author: issue.user?.login ?? null,
      url: issue.html_url, openedAt: issue.created_at, closedAt: issue.closed_at, updatedAt: new Date().toISOString()
    }));
    await tx.$executeRaw`
      INSERT INTO "Issue" ("id", "projectId", "providerId", "number", "title", "state", "labels", "author", "url", "openedAt", "closedAt", "updatedAt")
      SELECT row_data."id", row_data."projectId", row_data."providerId", row_data."number", row_data."title", row_data."state", row_data."labels", row_data."author", row_data."url", row_data."openedAt", row_data."closedAt", row_data."updatedAt"
      FROM jsonb_to_recordset(${JSON.stringify(rows)}::jsonb) AS row_data(
        "id" text, "projectId" text, "providerId" text, "number" integer, "title" text, "state" text,
        "labels" text[], "author" text, "url" text, "openedAt" timestamptz, "closedAt" timestamptz, "updatedAt" timestamptz
      )
      ON CONFLICT ("projectId", "providerId") DO UPDATE SET
        "number" = EXCLUDED."number", "title" = EXCLUDED."title", "state" = EXCLUDED."state",
        "labels" = EXCLUDED."labels", "author" = EXCLUDED."author", "url" = EXCLUDED."url",
        "closedAt" = EXCLUDED."closedAt", "updatedAt" = EXCLUDED."updatedAt"
    `;
  }
}

async function bulkUpsertPullRequests(tx: Prisma.TransactionClient, projectId: string, pullRequests: z.infer<typeof prSchema>[]) {
  for (let offset = 0; offset < pullRequests.length; offset += 500) {
    const rows = pullRequests.slice(offset, offset + 500).map(pr => ({
      id: randomUUID(), projectId, providerId: String(pr.id), number: pr.number, title: pr.title,
      state: pr.state, author: pr.user?.login ?? null, url: pr.html_url, additions: pr.additions ?? 0,
      deletions: pr.deletions ?? 0, openedAt: pr.created_at, mergedAt: pr.merged_at, closedAt: pr.closed_at,
      updatedAt: new Date().toISOString()
    }));
    await tx.$executeRaw`
      INSERT INTO "PullRequest" ("id", "projectId", "providerId", "number", "title", "state", "author", "url", "additions", "deletions", "openedAt", "mergedAt", "closedAt", "updatedAt")
      SELECT row_data."id", row_data."projectId", row_data."providerId", row_data."number", row_data."title", row_data."state", row_data."author", row_data."url", row_data."additions", row_data."deletions", row_data."openedAt", row_data."mergedAt", row_data."closedAt", row_data."updatedAt"
      FROM jsonb_to_recordset(${JSON.stringify(rows)}::jsonb) AS row_data(
        "id" text, "projectId" text, "providerId" text, "number" integer, "title" text, "state" text,
        "author" text, "url" text, "additions" integer, "deletions" integer, "openedAt" timestamptz,
        "mergedAt" timestamptz, "closedAt" timestamptz, "updatedAt" timestamptz
      )
      ON CONFLICT ("projectId", "providerId") DO UPDATE SET
        "number" = EXCLUDED."number", "title" = EXCLUDED."title", "state" = EXCLUDED."state",
        "author" = EXCLUDED."author", "url" = EXCLUDED."url", "additions" = EXCLUDED."additions",
        "deletions" = EXCLUDED."deletions", "mergedAt" = EXCLUDED."mergedAt",
        "closedAt" = EXCLUDED."closedAt", "updatedAt" = EXCLUDED."updatedAt"
    `;
  }
}

async function fetchGithubJson(url: string, token: string) {
  const response = await fetch(url, { signal: AbortSignal.timeout(20_000), headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' } });
  if (response.status === 403 || response.status === 429) throw new Error('GitHub rate limit reached; retry the analysis shortly.');
  if (!response.ok) throw new Error(`GitHub returned ${response.status} while reading repository source.`);
  return response.json();
}

async function mapLimit<T,R>(items:T[],limit:number,work:(item:T)=>Promise<R>):Promise<R[]>{
  const output=new Array<R>(items.length);let cursor=0;
  await Promise.all(Array.from({length:Math.min(limit,items.length)},async()=>{while(true){const index=cursor++;if(index>=items.length)return;output[index]=await work(items[index]!);}}));
  return output;
}

function isLockfile(filePath:string){const base=filePath.split('/').at(-1);return ['package-lock.json','npm-shrinkwrap.json','requirements.txt','requirements-dev.txt','go.sum','Cargo.lock','composer.lock'].includes(base||'');}

async function analyzeGithubProject(projectId:string,analysisRunId:string,encryptedToken:string){
  const run=await prisma.analysisRun.update({where:{id:analysisRunId},data:{status:'RUNNING',startedAt:new Date(),error:null}});
  try{
    const project=await prisma.project.findUniqueOrThrow({where:{id:projectId}});const token=decrypt(encryptedToken);
    const tree=treeSchema.parse(await fetchGithubJson(`https://api.github.com/repos/${project.fullName}/git/trees/${encodeURIComponent(project.defaultBranch)}?recursive=1`,token));
    const blobs=tree.tree.filter(item=>item.type==='blob');
    const sourceEntries:typeof blobs=[];let sourceBudget=20_000_000;
    for(const item of blobs){const size=item.size??0;if(isSourcePath(item.path)&&size<=250_000&&sourceEntries.length<500&&size<=sourceBudget){sourceEntries.push(item);sourceBudget-=size}}
    const lockEntries:typeof blobs=[];let lockBudget=15_000_000;
    for(const item of blobs){const size=item.size??0;if(isLockfile(item.path)&&size<=5_000_000&&lockEntries.length<30&&size<=lockBudget){lockEntries.push(item);lockBudget-=size}}
    const selected=[...new Map([...sourceEntries,...lockEntries].map(item=>[item.path,item])).values()];
    const sourceResults=await mapLimit(selected,8,async item=>{
      const blob=z.object({encoding:z.string(),content:z.string(),size:z.number().optional()}).parse(await fetchGithubJson(`https://api.github.com/repos/${project.fullName}/git/blobs/${item.sha}`,token));
      if(blob.encoding!=='base64'||(blob.size??0)>5_000_000)return null;
      const text=Buffer.from(blob.content,'base64').toString('utf8');if(text.includes('\u0000'))return null;
      return {path:item.path,text};
    });
    const readable=sourceResults.filter((item):item is SourceFile=>item!==null);
    const sourceFiles=readable.filter(file=>isSourcePath(file.path));
    const lockfiles=readable.filter(file=>isLockfile(file.path));
    let findings:FindingDraft[]=analyzeSource(sourceFiles,blobs.map(item=>item.path));
    const dependencies=lockfiles.flatMap(file=>parseLockfile(file.path,file.text));
    try{
      const dependencyFindings=await checkDependencies(dependencies);findings.push(...dependencyFindings);
      if(!dependencies.length)findings.push({fingerprint:`dependency-no-lockfile-${project.id}`,ruleId:'dependency.no-supported-lockfile',category:'Dependencies',severity:'INFO',confidence:'MEDIUM',title:'No supported dependency lockfile detected',message:'This scan could not build a resolved dependency inventory, so known vulnerable package versions were not checked.',remediation:'Commit the package manager lockfile for your runtime dependencies and run the scan again.',filePath:null,startLine:null,endLine:null,referenceUrl:null});
    }catch(error){findings.push({fingerprint:`dependency-service-unavailable-${project.id}`,ruleId:'dependency.advisory-service-unavailable',category:'Dependencies',severity:'INFO',confidence:'MEDIUM',title:'Dependency advisory check unavailable',message:'Source checks completed, but the OSV advisory service could not be reached. Dependency vulnerabilities were not verified.',remediation:'Retry the scan when the advisory service is reachable.',filePath:null,startLine:null,endLine:null,referenceUrl:'https://osv.dev/'});}
    if(tree.truncated)findings.push({fingerprint:`analysis-tree-truncated-${project.id}`,ruleId:'analysis.tree-truncated',category:'Coverage',severity:'INFO',confidence:'HIGH',title:'Repository tree was truncated',message:'GitHub returned a partial file tree for this repository. Some source files may not have been included.',remediation:'Reduce generated/vendor files tracked in the repository or scan a smaller service/repository boundary.',filePath:null,startLine:null,endLine:null,referenceUrl:null});
    await prisma.$transaction(async tx=>{
      for(let offset=0;offset<findings.length;offset+=250){const batch=findings.slice(offset,offset+250);await tx.finding.createMany({data:batch.map(item=>({...item,projectId,analysisRunId,status:'OPEN'})),skipDuplicates:true});}
      await tx.analysisRun.update({where:{id:run.id},data:{status:'COMPLETED',totalFiles:blobs.length,scannedFiles:sourceFiles.length,finishedAt:new Date()}});
    },{maxWait:10_000,timeout:120_000});
    return {files:sourceFiles.length,findings:findings.length};
  }catch(error){
    await prisma.analysisRun.update({where:{id:run.id},data:{status:'FAILED',finishedAt:new Date(),error:error instanceof Error?error.message.slice(0,500):'Analysis failed'}});
    throw error;
  }
}

const worker = new Worker('github-sync', async job => {
  if (job.name === 'sync-project') {
    const data = z.object({ syncRunId: z.string(), projectId: z.string(), accessToken: z.string() }).parse(job.data);
    const run = await prisma.syncRun.update({ where: { id: data.syncRunId }, data: { status: 'RUNNING', startedAt: new Date(), error: null } });
    try {
      const project = await prisma.project.findUniqueOrThrow({ where: { id: data.projectId } });
      const token = decrypt(data.accessToken);
      const [rawIssues, prs] = await Promise.all([getPages(`${project.fullName}/issues`, token, issueSchema), getPages(`${project.fullName}/pulls`, token, prSchema)]);
      const issues = rawIssues.filter(i => !('pull_request' in i));
      await prisma.$transaction(async tx => {
        await bulkUpsertIssues(tx, project.id, issues);
        await bulkUpsertPullRequests(tx, project.id, prs);
        await tx.project.update({ where: { id: project.id }, data: { lastSyncedAt: new Date() } });
        await tx.syncRun.update({ where: { id: run.id }, data: { status: 'SUCCEEDED', finishedAt: new Date() } });
      }, { maxWait: 10_000, timeout: 120_000 });
      return { issues: issues.length, pullRequests: prs.length };
    } catch (error) {
      await prisma.syncRun.update({ where: { id: run.id }, data: { status: 'FAILED', finishedAt: new Date(), error: error instanceof Error ? error.message.slice(0, 500) : 'Unknown error' } });
      throw error;
    }
  }
  if(job.name==='analyze-project'){
    const data=z.object({analysisRunId:z.string(),projectId:z.string(),accessToken:z.string()}).parse(job.data);
    return analyzeGithubProject(data.projectId,data.analysisRunId,data.accessToken);
  }
  if (job.name === 'webhook-event') {
    const { deliveryId } = z.object({ deliveryId: z.string() }).parse(job.data);
    await prisma.webhookEvent.updateMany({ where: { deliveryId }, data: { processedAt: new Date() } });
  }
}, { connection: redis, concurrency: 5, limiter: { max: 30, duration: 60_000 } });

worker.on('failed', (job, error) => console.error('GitHub job failed', job?.id, error.message));
const shutdown = async () => { await worker.close(); await queue.close(); await redis.quit(); await prisma.$disconnect(); };
process.once('SIGINT', () => void shutdown()); process.once('SIGTERM', () => void shutdown());
console.info('DevLens GitHub worker is running');
