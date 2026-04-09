import { Queue, Worker, QueueEvents } from 'bullmq';
import IORedis from 'ioredis';

// Queue names
export const QUEUE_NAME = 'git-secrets-scan';

/**
 * Helper to get a stable Redis connection
 */
export function getRedisConnection(redisUrl) {
  return new IORedis(redisUrl, {
    maxRetriesPerRequest: null,
  });
}

/**
 * Creates the producer queue that submits jobs
 */
export function createScanQueue(redisUrl) {
  const connection = getRedisConnection(redisUrl);
  return new Queue(QUEUE_NAME, { connection });
}

/**
 * Creates the events listener to track job completion
 */
export function createQueueEvents(redisUrl) {
  const connection = getRedisConnection(redisUrl);
  return new QueueEvents(QUEUE_NAME, { connection });
}

/**
 * Creates a worker that processes the jobs
 */
export function createWorker(redisUrl, processCallback) {
  const connection = getRedisConnection(redisUrl);
  
  // Create a worker that handles 2 concurrent clones per CPU/Node
  return new Worker(QUEUE_NAME, processCallback, {
    connection,
    concurrency: 2, 
  });
}
