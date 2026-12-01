// A single-service entry point for free demo hosts that don't offer workers.
// API and worker share one process; production Compose keeps them separate.
import './worker.js';
import './server.js';
