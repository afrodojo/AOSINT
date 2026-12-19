import { Worker, Job } from 'bullmq';
import {
  AssessmentJob,
  BatchDeduplicationSummary,
  NormalizedObservable,
  ObservableDeduplicator,
  TargetType,
  createSupabaseClientFromEnv,
} from '@aosint/core';
import { AdapterRegistry } from '@aosint/adapters';

// 1. Initialize AdapterRegistry with environment keys (Ransomwatch enabled by default)
const registry = AdapterRegistry.createWithDefaults({
  shodanApiKey: process.env.SHODAN_API_KEY,
  hibpApiKey: process.env.HIBP_API_KEY,
  dehashedApiKey: process.env.DEHASHED_API_KEY,
  dehashedEmail: process.env.DEHASHED_EMAIL,
  ransomwatchFeedUrl: process.env.RANSOMWATCH_FEED_URL,
});

// 2. Initialize Supabase client (falls back to in-memory store if SUPABASE_URL/KEY are unset)
const dbClient = createSupabaseClientFromEnv(process.env);
const deduplicator = new ObservableDeduplicator(dbClient);

console.log(
  `[Worker] Loaded adapters: ${registry.getRegisteredNames().join(', ') || 'None'} | Storage: ${dbClient.mode}`
);

// Redis Connection Settings
const connection = {
  host: process.env.REDIS_HOST || 'localhost',
  port: parseInt(process.env.REDIS_PORT || '6379', 10),
  password: process.env.REDIS_PASSWORD || undefined,
};

export interface AssessmentJobResult {
  jobId: string;
  tenantId: string;
  count: number;
  created: number;
  updated: number;
  observables: BatchDeduplicationSummary['results'];
}

/**
 * BullMQ Job Processor: executes matching adapters, normalizes & scrubs results,
 * deduplicates against Supabase's `osint_observables` table, and returns persisted records.
 */
export async function processAssessmentJob(job: Job<AssessmentJob>): Promise<AssessmentJobResult> {
  const { jobId, target, targetType, options } = job.data;
  const tenantId = job.data.tenantId || 'global';

  console.log(
    `[+] [Job ${jobId}] Starting OSINT assessment for target: "${target}" (${targetType}) [tenant=${tenantId}]`
  );

  await job.updateProgress(10);

  // Support continuous feed polling when job.name === 'poll-feeds'
  if (job.name === 'poll-feeds') {
    const feedAdapters = registry.getFeedAdapters();
    const collected: NormalizedObservable[] = [];

    for (const adapter of feedAdapters) {
      if (options?.adapters && options.adapters.length > 0 && !options.adapters.includes(adapter.name)) {
        continue;
      }
      try {
        const items = await adapter.pollFeed!({ limit: 100 });
        collected.push(...items);
      } catch (err) {
        console.error(`[!] [Job ${jobId}] Feed poll failed (${adapter.name}):`, err);
      }
    }

    await job.updateProgress(70);
    const summary = await deduplicator.upsertBatch(collected, { tenantId, jobId });
    await job.updateProgress(100);

    return {
      jobId,
      tenantId,
      count: summary.total,
      created: summary.created,
      updated: summary.updated,
      observables: summary.results,
    };
  }

  // Target-driven collection
  let activeAdapters = registry.getAdaptersForType(targetType as TargetType);
  if (options?.adapters && options.adapters.length > 0) {
    activeAdapters = activeAdapters.filter((adapter) => options.adapters!.includes(adapter.name));
  }

  if (activeAdapters.length === 0) {
    console.warn(`[-] [Job ${jobId}] No matching active adapters found for target type: ${targetType}`);
    await job.updateProgress(100);
    return { jobId, tenantId, count: 0, created: 0, updated: 0, observables: [] };
  }

  console.log(`[*] [Job ${jobId}] Executing adapters: ${activeAdapters.map((a) => a.name).join(', ')}`);

  const adapterPromises = activeAdapters.map(async (adapter) => {
    try {
      return await adapter.run(target, targetType as TargetType);
    } catch (error) {
      console.error(`[!] [Job ${jobId}] Adapter execution failed (${adapter.name}):`, error);
      return [] as NormalizedObservable[];
    }
  });

  const results = await Promise.all(adapterPromises);
  await job.updateProgress(70);

  const aggregatedObservables = results.flat();
  const summary = await deduplicator.upsertBatch(aggregatedObservables, { tenantId, jobId });

  console.log(
    `[✔] [Job ${jobId}] Completed. Processed ${summary.total} observables (created=${summary.created}, updated=${summary.updated}).`
  );
  await job.updateProgress(100);

  return {
    jobId,
    tenantId,
    count: summary.total,
    created: summary.created,
    updated: summary.updated,
    observables: summary.results,
  };
}

// Instantiate BullMQ Worker (skip auto-connect when imported in unit tests)
export const worker =
  process.env.NODE_ENV === 'test'
    ? null
    : new Worker<AssessmentJob>('osint-assessments', processAssessmentJob, {
        connection,
        concurrency: parseInt(process.env.WORKER_CONCURRENCY || '5', 10),
      });

if (worker) {
  worker.on('completed', (job) => {
    console.log(`[Job ${job.id}] Successfully processed.`);
  });

  worker.on('failed', (job, err) => {
    console.error(`[Job ${job?.id}] Failed with error: ${err.message}`);
  });

  worker.on('error', (err) => {
    console.error('[Worker Error]', err);
  });
}
