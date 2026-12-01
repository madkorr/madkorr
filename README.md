# DevLens

DevLens is a codebase analysis and engineering control center. Connect GitHub, scan tracked source and dependency lockfiles, review evidence-backed findings with remediation guidance, track accepted or resolved issues, and keep repository work visible alongside issues and pull requests.

## Included

- Fastify/TypeScript API with structured errors, security headers, strict CORS, Redis-backed shared rate limits, request limits, health/readiness endpoints, graceful shutdown, and production environment validation.
- PostgreSQL data model for users, sessions, workspaces, memberships, repositories, issues, pull requests, sync runs, OAuth accounts, and webhook deliveries.
- Password registration/login, short-lived JWT access tokens, rotating opaque refresh tokens, Argon2id password hashes, and encrypted integration tokens.
- GitHub OAuth connection, repository import/sync kickoff, signature-verified and deduplicated webhook intake, and a Redis/BullMQ queue foundation. Repository, issue, and pull request records are upserted in batches of 500.
- Asynchronous code analysis with bounded repository/file budgets and concurrency. Static checks flag common secret/TLS/shell/SQL/deserialization/HTML hazards, swallowed errors, async overlap, broad concurrency, large modules, type escapes, test discovery gaps, high fanout, and circular imports.
- Dependency inventory from supported npm, pip requirements, Go, Cargo, and Composer lockfiles, checked in batches against OSV advisories. Findings include confidence, file/line evidence when available, remediation guidance, and triage status.
- Docker Compose for local PostgreSQL and Redis; container build for the API.

## Local setup

Use Node.js 22 or newer, PostgreSQL, and Redis. Docker Compose is provided; a compatible local PostgreSQL and Redis installation also works.

1. Copy `.env.example` to `.env`. Set `JWT_SECRET` to a unique random value of at least 32 characters and `TOKEN_ENCRYPTION_KEY` to 32 random bytes encoded as 64 hex characters. Configure `TRUST_PROXY` with the trusted proxy IPs or CIDRs when running behind a proxy.
2. Start PostgreSQL and Redis with Docker Compose or your local service manager.
3. Install the lockfile-pinned dependencies with `npm ci`.
4. The initial PostgreSQL migration is checked in under `prisma/migrations`; apply it with `npm run db:migrate`.
5. Start the API with `npm run dev` and the background job processor with `npm run start:worker` (after `npm run build`), then open `http://localhost:4000`.

Health endpoints: `/health/live` and `/health/ready`. API routes use the `/api/v1` prefix.

## API surface

Send JSON with `Content-Type: application/json`. Authenticated routes accept `Authorization: Bearer <accessToken>`. Access tokens expire after 15 minutes; exchange the refresh token at `/api/v1/auth/refresh` to rotate the session.

| Method and path | Purpose |
| --- | --- |
| `POST /api/v1/auth/register` | Create an account and its first workspace |
| `POST /api/v1/auth/login` | Start a session |
| `POST /api/v1/auth/refresh` | Rotate a refresh token |
| `POST /api/v1/auth/logout` | Revoke a refresh token |
| `GET /api/v1/auth/me` | Read the current account |
| `GET /api/v1/workspaces` | List the current account’s workspaces |
| `GET /api/v1/projects` | List accessible projects, with cursor pagination |
| `GET /api/v1/projects/:projectId/overview` | Read issue and pull request counts, recent pull requests, and sync status |
| `GET /api/v1/projects/:projectId/issues` | List a repository’s issues; supports `state=open|closed|all` and cursor pagination |
| `GET /api/v1/projects/:projectId/pull-requests` | List pull requests; supports `state=open|closed|all` and cursor pagination |
| `POST /api/v1/projects/:projectId/analyze` | Queue a repository analysis |
| `GET /api/v1/projects/:projectId/analysis` | Read the latest scan and findings |
| `PATCH /api/v1/findings/:findingId/status` | Mark a finding `OPEN`, `RESOLVED`, or `ACCEPTED` |
| `GET /api/v1/workspaces/dashboard?workspaceId=...` | Read workspace totals and recent pull request and sync activity |
| `GET /api/v1/integrations/github/connect` | Begin GitHub OAuth |
| `GET /api/v1/integrations/github/status` | Check GitHub connection status |
| `POST /api/v1/integrations/github/sync` | Import repositories and queue issue/PR syncs; body: `{ "workspaceId": "..." }` |
| `DELETE /api/v1/integrations/github/connection` | Remove the stored GitHub connection |
| `POST /api/v1/integrations/github/webhook` | Verify and enqueue GitHub webhook deliveries |

Errors use `{ "error": { "code": "...", "message": "..." } }`. Registration requires a valid email and a password of at least 12 characters.

## GitHub setup

Create a GitHub OAuth App and set its callback URL to the value in `GITHUB_CALLBACK_URL`. Configure its client ID and secret in the environment. Set a webhook secret and configure the webhook endpoint `/api/v1/integrations/github/webhook`. The webhook handler verifies HMAC signatures and records unique delivery IDs.

## Production deployment

### Free demo deployment (Render)

The root `render.yaml` prepares one free Docker web service. For a demo, it starts the API and BullMQ worker in the same process and applies database migrations at startup. Create free PostgreSQL and TLS Redis instances with providers such as Neon and Upstash, then:

1. Push this project to a GitHub repository.
2. Create free accounts at Render, Neon, and Upstash.
3. In Render, choose **New > Blueprint**, connect the repository, and deploy the Blueprint. When prompted, paste the Neon PostgreSQL URL with `sslmode=require` and the Upstash Redis URL beginning with `rediss://`.
4. Wait for the first deploy to finish. Render will show a temporary `https://...onrender.com` address. Free web services sleep after 15 minutes without visits, so the first visit after a quiet period can take about a minute. Keep the project small; scans and the web app share the free service's limited memory.
5. To enable GitHub connection, create a GitHub OAuth App. Set its callback URL to `https://YOUR-RENDER-ADDRESS/api/v1/integrations/github/callback`, then add `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` in the Render service's environment settings and redeploy. Only use repositories you own while evaluating this OAuth setup; the current OAuth permission is broad.

This path is for a temporary demo, not a production service. Render free web services can sleep, free Render PostgreSQL expires after 30 days, and free providers have usage limits. Back up anything you need to keep. Render does not offer free continuously running Background Worker services, which is why this demo runs the worker in the web process. The regular Docker Compose setup below keeps API and worker as separate services for production infrastructure.

Production deployment is prepared but requires operator-owned infrastructure and secrets. Start from `deploy/.env.production.example`, create `deploy/.env.production` with real values, and restrict it to the deployment operator (`chmod 600`). Do not commit it. Use managed PostgreSQL and Redis with TLS, a stable HTTPS origin, unique random secrets per environment, and a GitHub OAuth app. Set `TRUST_PROXY` to only the trusted proxy/load-balancer IPs or CIDRs; never trust all forwarded addresses. Configure proxy access logs to redact OAuth callback query parameters (`code` and `state`).

The image has an API runtime target and a one-shot migration target. From the repository root, build the API and migration images, apply migrations, then start the API and worker:

```sh
docker compose -f deploy/compose.production.yml --profile release build api migrate
docker compose -f deploy/compose.production.yml --profile release run --rm migrate
docker compose -f deploy/compose.production.yml up -d api worker
```

The API binds to loopback on the host for a local TLS reverse proxy. If the proxy is on another host or you use a container platform, configure a private network route instead of exposing the API directly. Review CPU/memory limits for expected scan volume. The deployment operator must also set up database backups and restore drills, domain/TLS, vulnerability alerting, monitoring for `/health/ready` and queue lag, log retention, and secret/key rotation. CI runs dependency audit, type checking, a production build, and container build checks for pushes and pull requests.

**Security boundary:** The current GitHub integration uses a GitHub OAuth App with the classic `repo` scope, which is broad and can grant write-capable access to repositories even though DevLens reads repository data. For a multi-user hosted production service, replace this with a GitHub App configured for read-only repository permissions before inviting users. Email verification and password recovery also need a configured email delivery provider. Until those items and the deployment controls above are complete, treat this as a hardened deployment foundation, not a production-ready hosted service.

## Analysis boundary

Analysis currently uses transparent static pattern checks and OSV lockfile lookups; it does not execute repository code, run the project’s own test suite, inspect production telemetry, provision cloud accounts, or produce automatic code patches. Pattern matches can be false positives and should be reviewed with the displayed confidence and evidence. Scans are bounded to 500 source files / 20 MB of source and 30 lockfiles / 15 MB of lockfile data. GitHub OAuth credentials and an authorized repository connection are required to scan remote code.

## Current boundary

This is a production-oriented application foundation, not a complete hosted product. GitHub repository, issue, pull request sync, and bounded code analysis are implemented; webhook events are accepted and recorded, while event-specific refresh behavior remains to be added. Email verification/password recovery, organization invitations/billing, AI provider integration, broader language-aware analysis, and event-specific webhook refresh still need implementation and credentials.
