'use strict';

/**
 * One piece of accounting work per node at a time. A node reports running
 * totals, and anything lower than the last reading counts as a counter reset, so
 * a slow older reading applied after a newer one would be added all over again.
 * Reading a node and removing a credential (which also returns totals) therefore
 * take turns.
 *
 * This holds within one process, which is how the control plane runs. Running
 * several instances would need a database lock instead.
 */

const queues = new Map(); // server id -> the last queued job

/**
 * Run `job` once every earlier job for this node has finished. A job must not
 * ask for the same node's turn again, or it would wait for itself.
 */
function withNodeLock(serverId, job) {
  const run = (queues.get(serverId) || Promise.resolve()).then(job);
  // A failed job still passes the turn on; its caller gets the error.
  queues.set(serverId, run.catch(() => {}));
  return run;
}

module.exports = { withNodeLock };
