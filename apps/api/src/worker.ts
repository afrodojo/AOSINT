import { createApp } from './app';
import { WorkerEnv } from './env';
import { runScheduledIngestion } from './scheduled';

const app = createApp();

/**
 * Cloudflare Workers module entrypoint:
 * - `fetch`: handles `/api/*` and `/health` via Hono, falling through to Workers Static Assets (`env.ASSETS`) for the SPA.
 * - `scheduled`: executes the 6-hour cron feed ingestion (Ransomwatch + watchlist breach metadata -> Supabase -> webhooks).
 */
export default {
  async fetch(request: Request, env: WorkerEnv, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname.startsWith('/api/') || url.pathname === '/health') {
      return app.fetch(request, env, ctx);
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response('AOSINT API Worker is running. Build apps/web to serve Static Assets.', {
      status: 200,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  },

  async scheduled(
    controller: ScheduledController,
    env: WorkerEnv,
    ctx: ExecutionContext
  ): Promise<void> {
    ctx.waitUntil(
      runScheduledIngestion(env, { cron: controller.cron }).then((summary) => {
        console.log(
          JSON.stringify({
            event: 'aosint.scheduled_sync',
            cron: controller.cron,
            created: summary.created,
            updated: summary.updated,
            webhooks_dispatched: summary.webhooks_dispatched,
            error_count: summary.errors.length,
            errors: summary.errors,
          })
        );
      })
    );
  },
};
