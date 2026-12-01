import { buildApp } from './app.js';
import { env } from './config/env.js';

const app = await buildApp();
const shutdown = async (signal: string) => {
  app.log.info({ signal }, 'Shutting down');
  try { await app.close(); }
  catch (error) { app.log.error(error); process.exitCode = 1; }
};
process.once('SIGINT', () => void shutdown('SIGINT'));
process.once('SIGTERM', () => void shutdown('SIGTERM'));
try { await app.listen({ port: env.PORT, host: env.HOST }); }
catch (error) { app.log.error(error); process.exit(1); }
