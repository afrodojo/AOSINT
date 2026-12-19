import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { DataRepositoryClient, NarrativeEnricher } from '@aosint/core';
import { AppEnv, createApiKeyAuthMiddleware } from './middleware/apiKeyAuth';
import { createApiKeyRoutes } from './routes/apiKeys';
import { createObservableRoutes } from './routes/observables';
import { createWebhookRoutes } from './routes/webhooks';
import { createExportRoutes } from './routes/exports';
import { createFeedRoutes } from './routes/feeds';
import { createKeyRoutes } from './routes/keys';
import { createBundleRoutes } from './routes/bundles';
import { createBriefRoutes } from './routes/briefs';
import { createAssessmentRoutes } from './routes/assessments';
import { createInvestigationRoutes } from './routes/investigations';
import { authProvisionRoutes } from './routes/authProvision';
import { billingRoutes, requireMinimumPlan } from './routes/billing';

export interface CreateAppOptions {
  clientOverride?: import('@aosint/core').DataRepositoryClient;
  repositoryClient?: DataRepositoryClient;
  fetchImpl?: typeof fetch;
  narrativeEnricher?: NarrativeEnricher;
}

/**
 * Creates the edge-native Hono application for AOSINT `/api/v1/*` and `/health`.
 * Runs natively on Cloudflare Workers with zero Node-only dependencies.
 */
export function createApp(options: CreateAppOptions = {}) {
  const app = new Hono<AppEnv>();

  // CORS for SPA + B2B browser clients
  app.use('/api/*', async (c, next) => {
    const origin = c.env?.CORS_ORIGIN || '*';
    const corsMiddleware = cors({
      origin,
      allowMethods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
      allowHeaders: ['Content-Type', 'X-API-Key', 'Authorization', 'Accept', 'Stripe-Signature'],
      exposeHeaders: ['Content-Disposition'],
    });
    return corsMiddleware(c, next);
  });

  // Public health check
  app.get('/health', (c) =>
    c.json({
      status: 'ok',
      runtime: 'cloudflare-workers-hono',
      version: 'v1',
      timestamp: new Date().toISOString(),
    })
  );

  // Auth & Tenant Provisioning (/api/auth/provision-tenant)
  app.route('/api/auth', authProvisionRoutes);

  // Billing endpoints (/api/billing/webhook/stripe, /api/billing/plan-status)
  app.route('/api/billing', billingRoutes);

  // Versioned B2B & Analyst API (/api/v1/*) — all endpoints require valid X-API-Key (Rule 5)
  const v1 = new Hono<AppEnv>();
  v1.use('*', createApiKeyAuthMiddleware({ clientOverride: options.repositoryClient }));

  // Enforce tier access on higher-tier workflows (pro = SOC & Threat Team+, enterprise = Defense & Enterprise)
  v1.use('/webhooks/*', requireMinimumPlan('pro'));
  v1.use('/webhooks', requireMinimumPlan('pro'));
  v1.use('/briefs/*', requireMinimumPlan('pro'));
  v1.use('/briefs', requireMinimumPlan('pro'));
  v1.use('/exports/*', requireMinimumPlan('pro'));
  v1.use('/exports', requireMinimumPlan('pro'));
  v1.use('/assessments/*', requireMinimumPlan('enterprise'));
  v1.use('/assessments', requireMinimumPlan('enterprise'));

  v1.route('/', createApiKeyRoutes());
  v1.route('/', createObservableRoutes({ fetchImpl: options.fetchImpl }));
  v1.route('/', createWebhookRoutes({ fetchImpl: options.fetchImpl }));
  v1.route('/', createExportRoutes());
  v1.route('/', createFeedRoutes());
  v1.route('/', createKeyRoutes());
  v1.route('/', createBundleRoutes());
  v1.route('/', createBriefRoutes({ narrativeEnricher: options.narrativeEnricher }));
  v1.route('/', createAssessmentRoutes({ fetchImpl: options.fetchImpl }));
  v1.route('/', createInvestigationRoutes());

  app.route('/api/v1', v1);

  // Clean JSON 404 for unknown API paths
  app.all('/api/*', (c) =>
    c.json(
      {
        error: 'NOT_FOUND',
        message: `Endpoint ${c.req.method} ${c.req.path} does not exist.`,
      },
      404
    )
  );

  // Global error handler
  app.onError((err, c) => {
    console.error('[AOSINT API Error]', err);
    return c.json(
      {
        error: 'INTERNAL_ERROR',
        message: err.message || 'An unexpected error occurred.',
      },
      500
    );
  });

  return app;
}




